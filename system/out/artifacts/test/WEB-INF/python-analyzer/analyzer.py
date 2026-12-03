#!/usr/bin/env python3
"""Python cryptographic API misuse analyzer used by the Java assessment system.

The implementation intentionally uses only the Python standard library so the
deployed Java application can invoke it without installing third-party packages.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

SHARED_FLOW = Path(__file__).resolve().parent.parent / "security-flow"
if str(SHARED_FLOW) not in sys.path:
    sys.path.insert(0, str(SHARED_FLOW))

from cpg_adapter import build_cpg_facts
from flow_engine import analyze_security_flows
from governance import enrich, catalog_path, authorization_sources
from rule_loader import FlowRuleError, load_flow_rules, matching_rule_ids
from semantic_protocol import analyze_protocols, load_semantic_rules
from source_filter import filter_sources, imports_for_file


EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__",
    ".venv", "venv", "env", "site-packages", "node_modules", "dist", "build",
    ".crypto-sast-reports", ".crypto-sast-work",
}
SECRET_NAME = re.compile(
    r"(?i)(password|passwd|pwd|secret|private.?key|api.?key|access.?key|token|salt|nonce|iv|key)$"
)
AST_POLICY_DIR = Path(__file__).resolve().parent / "rules" / "data_protection"
RANDOM_EVENT = json.loads((AST_POLICY_DIR / "random.flow.json").read_text(encoding="utf-8"))["EVENTS"]["GENERATE"][0]["api"]
ENCRYPT_EVENT = json.loads((AST_POLICY_DIR / "encryption_fallback.flow.json").read_text(encoding="utf-8"))["EVENTS"]["ENCRYPT"][0]["api"]
WEAK_HASHES = {"md4", "md5", "sha1"}
WEAK_CIPHERS = {"des", "des3", "arc2", "arc4", "rc2", "rc4", "blowfish"}


def _elapsed(started: float) -> float:
    return round(time.perf_counter() - started, 3)


def load_commercial_rules() -> dict[str, dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}
    rule_dir = Path(__file__).resolve().parent / "rules" / "commercial"
    if not rule_dir.is_dir():
        return rules
    for rule_file in sorted(rule_dir.glob("*.json")):
        try:
            document = json.loads(rule_file.read_text(encoding="utf-8"))
            for key, value in document.get("rules", {}).items():
                value["sourceFile"] = rule_file.name
                rules[key] = value
        except (OSError, json.JSONDecodeError):
            continue
    return rules


COMMERCIAL_RULES = load_commercial_rules()


@dataclass
class ResolvedValue:
    value: Any = None
    kind: str = "unknown"
    source: str = "unknown"
    line: int = 0
    hardcoded: bool = False

    @property
    def byte_length(self) -> int | None:
        if isinstance(self.value, bytes):
            return len(self.value)
        if isinstance(self.value, str):
            return len(self.value.encode("utf-8"))
        if isinstance(self.value, (list, tuple)):
            return len(self.value)
        return None


@dataclass
class Finding:
    ruleId: str
    title: str
    severity: str
    category: str
    algorithm: str
    file: str
    line: int
    column: int
    api: str
    message: str
    actual: str
    expected: str
    evidence: str
    recommendation: str
    confidence: str = "HIGH"
    dataFlow: list[str] = field(default_factory=list)


class PythonFileAnalyzer(ast.NodeVisitor):
    def __init__(self, project_root: Path, file_path: Path, source: str):
        self.project_root = project_root
        self.file_path = file_path
        self.source = source
        self.aliases: dict[str, str] = {}
        self.callable_aliases: dict[str, str] = {}
        self.object_types: dict[str, str] = {}
        self.object_states: dict[str, set[str]] = {}
        self.scopes: list[dict[str, ResolvedValue]] = [{}]
        self.findings: list[Finding] = []
        self.seen: set[tuple[str, int, int, str]] = set()

    def analyze(self, tree: ast.AST) -> list[Finding]:
        self.visit(tree)
        return self.findings

    @property
    def env(self) -> dict[str, ResolvedValue]:
        return self.scopes[-1]

    def lookup(self, name: str) -> ResolvedValue:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return ResolvedValue()

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            local = item.asname or item.name.split(".")[0]
            self.aliases[local] = item.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for item in node.names:
            if item.name == "*":
                continue
            local = item.asname or item.name
            self.aliases[local] = f"{module}.{item.name}".strip(".")

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.scopes.append({})
        for arg in node.args.args + node.args.kwonlyargs:
            self.env[arg.arg] = ResolvedValue(source="parameter", line=arg.lineno)
        if node.args.vararg:
            self.env[node.args.vararg.arg] = ResolvedValue(source="parameter", line=node.args.vararg.lineno)
        if node.args.kwarg:
            self.env[node.args.kwarg.arg] = ResolvedValue(source="parameter", line=node.args.kwarg.lineno)
        for statement in node.body:
            self.visit(statement)
        self.scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node: ast.Assign) -> None:
        value = self.resolve_value(node.value)
        callable_name = self.expression_name(node.value)
        object_type = self.call_name(node.value) if isinstance(node.value, ast.Call) else ""
        for target in node.targets:
            for name in self.target_names(target):
                self.env[name] = value
                if callable_name and not isinstance(node.value, ast.Call):
                    self.callable_aliases[name] = callable_name
                if object_type:
                    self.object_types[name] = object_type
                    self.object_states[name] = {"constructed"}
                self.check_secret_assignment(name, value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is None:
            return
        value = self.resolve_value(node.value)
        for name in self.target_names(node.target):
            self.env[name] = value
            self.check_secret_assignment(name, value, node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        api = self.call_name(node)
        lower = api.lower()

        if api.endswith(".set_key") and isinstance(node.func, ast.Attribute):
            receiver = self.receiver_name(node)
            modes = self.object_states.setdefault(receiver, set())
            modes.discard("encrypt_mode")
            if len(node.args) > 1 and self.expression_name(node.args[1]).endswith(".SM4_ENCRYPT"):
                modes.add("encrypt_mode")
        self.check_weak_hash(node, api, lower)
        self.check_weak_cipher(node, api, lower)
        self.check_cipher_construction(node, api, lower)
        self.check_random(node, api, lower)
        self.check_tls(node, api, lower)
        self.check_rsa(node, api, lower)
        self.check_kdf(node, api, lower)
        self.check_jwt(node, api, lower)
        self.check_commercial_crypto(node, api, lower)
        self.generic_visit(node)

    def check_weak_hash(self, node: ast.Call, api: str, lower: str) -> None:
        algorithm = ""
        if lower.endswith("hashlib.md5") or lower == "hashlib.md5":
            algorithm = "MD5"
        elif lower.endswith("hashlib.sha1") or lower == "hashlib.sha1":
            algorithm = "SHA-1"
        elif lower.endswith("hashlib.new") and node.args:
            name = self.resolve_value(node.args[0]).value
            if isinstance(name, str) and name.lower().replace("-", "") in WEAK_HASHES:
                algorithm = name.upper()
        if algorithm:
            self.add_finding(
                node, "PY-CRYPTO-001", "使用弱杂凑算法", "HIGH", "WEAK_ALGORITHM",
                algorithm, api, f"检测到 {algorithm} 密码杂凑调用。",
                algorithm, "安全杂凑算法（如 SHA-256/SHA-3）；口令存储使用专用口令哈希",
                "替换弱杂凑算法；口令场景使用 Argon2、scrypt、bcrypt 或 PBKDF2。"
            )

    def check_weak_cipher(self, node: ast.Call, api: str, lower: str) -> None:
        components = set(re.split(r"[^a-z0-9]+", lower))
        weak = next((name for name in WEAK_CIPHERS if name in components), None)
        if weak and any(marker in lower for marker in ("crypto.cipher", "algorithms", "cipher")):
            self.add_finding(
                node, "PY-CRYPTO-002", "使用弱对称密码算法", "HIGH", "WEAK_ALGORITHM",
                weak.upper(), api, f"检测到弱密码算法 {weak.upper()}。",
                weak.upper(), "AES-GCM、ChaCha20-Poly1305 或合规国密算法",
                "停止使用该弱算法，迁移到认证加密算法。"
            )

    def check_cipher_construction(self, node: ast.Call, api: str, lower: str) -> None:
        if self.is_pycryptodome_aes_new(lower):
            key = self.arg_value(node, 0, "key")
            mode_expr = self.arg_expr(node, 1, "mode")
            mode = self.expression_name(mode_expr).upper() if mode_expr else ""
            if mode.endswith("MODE_ECB") or mode == "ECB":
                self.add_finding(
                    node, "PY-CRYPTO-003", "使用 ECB 工作模式", "HIGH", "INSECURE_MODE",
                    "AES", api, "检测到 AES.MODE_ECB。ECB 会泄露相同明文分组模式。",
                    mode or "ECB", "GCM、EAX 等认证加密模式",
                    "优先改用 AES-GCM，并为每次加密生成唯一 nonce。"
                )
            self.check_key(node, api, "AES", key, {16, 24, 32})
            iv = self.arg_value(node, 2, "iv", "nonce")
            if mode.endswith("MODE_GCM") or mode == "GCM":
                self.check_nonce(node, api, "AES-GCM", iv)
            else:
                self.check_iv(node, api, "AES", iv, 16, mode)

        if lower.endswith("cryptography.hazmat.primitives.ciphers.modes.ecb") or lower.endswith("modes.ecb"):
            self.add_finding(
                node, "PY-CRYPTO-003", "使用 ECB 工作模式", "HIGH", "INSECURE_MODE",
                "分组密码", api, "检测到 cryptography 的 ECB 模式对象。",
                "ECB", "GCM 等认证加密模式", "改用 modes.GCM，并使用唯一 nonce。"
            )

        if lower.endswith("cryptography.hazmat.primitives.ciphers.algorithms.aes") or lower.endswith("algorithms.aes"):
            self.check_key(node, api, "AES", self.arg_value(node, 0, "key"), {16, 24, 32})

        if lower.endswith("cryptography.hazmat.primitives.ciphers.modes.cbc") or lower.endswith("modes.cbc"):
            self.check_iv(node, api, "AES", self.arg_value(node, 0, "initialization_vector"), 16, "CBC")

        if lower.endswith("cryptography.hazmat.primitives.ciphers.modes.gcm") or lower.endswith("modes.gcm"):
            nonce = self.arg_value(node, 0, "initialization_vector")
            self.check_nonce(node, api, "AES-GCM", nonce)

    def check_random(self, node: ast.Call, api: str, lower: str) -> None:
        if re.fullmatch(RANDOM_EVENT, api):
            self.add_finding(node, "PY-CRYPTO-009", "项目禁止使用非密码学随机源", "HIGH",
                             "WEAK_RANDOM", "RANDOM", api, "调用了项目禁用的普通伪随机接口。",
                             api, "密码学安全随机源", "使用 secrets 或 os.urandom()。")

    def visit_Try(self, node: ast.Try) -> None:
        # Compare the actual encryption input with the fallback value written
        # to the same output variable (or returned on both paths).
        for operation in node.body:
            if not isinstance(operation, (ast.Assign, ast.Return)) or not isinstance(operation.value, ast.Call):
                continue
            call = operation.value
            api = self.call_name(call)
            if not re.fullmatch(ENCRYPT_EVENT, api) or not call.args:
                continue
            # GmSSL's crypt_* APIs support both directions. Require an explicit encryption setup.
            if api.endswith(("crypt_cbc", "crypt_ecb")) and self.object_states.get(self.receiver_name(call), set()).isdisjoint({"encrypt_mode"}):
                continue
            plain = call.args[-1]
            if not isinstance(plain, (ast.Name, ast.Attribute)):
                continue
            for handler in node.handlers:
                for fallback in handler.body:
                    if type(operation) is not type(fallback) or fallback.value is None:
                        continue
                    if isinstance(operation, ast.Assign) and [ast.dump(t) for t in operation.targets] != [ast.dump(t) for t in fallback.targets]:
                        continue
                    if ast.dump(plain) == ast.dump(fallback.value):
                        self.add_finding(fallback, "PY-CRYPTO-DOWNGRADE", "加密失败后回退明文", "HIGH",
                                         "CRYPTO_USAGE", "加密降级", api, "异常分支直接使用同一加密输入。",
                                         ast.unparse(fallback), "失败时停止或使用等效保护", "移除明文回退。")
        self.generic_visit(node)

    def check_tls(self, node: ast.Call, api: str, lower: str) -> None:
        if lower.endswith("ssl._create_unverified_context"):
            self.add_finding(
                node, "PY-CRYPTO-010", "TLS 证书验证被关闭", "CRITICAL", "TLS_VALIDATION",
                "TLS", api, "使用了不验证服务端证书的 SSLContext。",
                api, "启用证书链和主机名验证", "使用 ssl.create_default_context()。"
            )
        for keyword in node.keywords:
            if keyword.arg == "verify" and self.resolve_value(keyword.value).value is False:
                self.add_finding(
                    node, "PY-CRYPTO-010", "TLS 证书验证被关闭", "CRITICAL", "TLS_VALIDATION",
                    "TLS", api, "调用参数 verify=False。",
                    "verify=False", "verify=True 或指定可信 CA", "启用证书验证并配置可信 CA。"
                )

    def check_rsa(self, node: ast.Call, api: str, lower: str) -> None:
        if lower.endswith("rsa.generate_private_key"):
            size = self.arg_value(node, 1, "key_size").value
            if isinstance(size, int) and size < 2048:
                self.add_finding(
                    node, "PY-CRYPTO-011", "RSA 密钥长度不足", "HIGH", "KEY_LENGTH",
                    "RSA", api, f"RSA 密钥长度为 {size} 位。",
                    f"{size} bit", ">= 2048 bit", "至少使用 2048 位 RSA 密钥。"
                )
        if lower.endswith(".encrypt") and len(node.args) >= 2:
            padding_name = self.expression_name(node.args[1]).lower()
            if "pkcs1v15" in padding_name:
                self.add_finding(
                    node, "PY-CRYPTO-012", "RSA 加密使用 PKCS#1 v1.5 填充", "HIGH", "INSECURE_PADDING",
                    "RSA", api, "RSA 加密调用使用了 PKCS1v15 填充。",
                    "PKCS1v15", "OAEP(SHA-256)", "将RSA加密填充替换为 OAEP，并使用 SHA-256。"
                )

    def check_kdf(self, node: ast.Call, api: str, lower: str) -> None:
        if lower.endswith("pbkdf2hmac") or lower.endswith("pbkdf2_hmac"):
            iterations = self.arg_value(node, 2, "iterations").value
            if isinstance(iterations, int) and iterations < 100_000:
                self.add_finding(
                    node, "PY-CRYPTO-013", "PBKDF2 迭代次数偏低", "MEDIUM", "KDF_PARAMETER",
                    "PBKDF2", api, f"PBKDF2 迭代次数为 {iterations}。",
                    str(iterations), ">= 100000（项目基线，可按标准配置）",
                    "提高迭代次数，并根据部署性能和最新安全基线定期调整。"
                )

    def check_jwt(self, node: ast.Call, api: str, lower: str) -> None:
        if not any(name in lower for name in ("jwt.encode", "jwt.decode")):
            return
        algorithm = self.arg_value(node, 2, "algorithm", "algorithms").value
        if isinstance(algorithm, str) and algorithm.lower() == "none":
            self.add_finding(
                node, "PY-CRYPTO-014", "JWT 使用 none 算法", "CRITICAL", "JWT_VALIDATION",
                "JWT", api, "JWT 签名算法被设置为 none。",
                "none", "明确允许的签名算法", "禁止 none，显式限制可接受算法列表。"
            )
        for keyword in node.keywords:
            if keyword.arg == "options":
                value = self.resolve_mapping(keyword.value)
                if value.get("verify_signature") is False:
                    self.add_finding(
                        node, "PY-CRYPTO-014", "JWT 签名验证被关闭", "CRITICAL", "JWT_VALIDATION",
                        "JWT", api, "JWT 解码关闭了签名验证。",
                        "verify_signature=False", "verify_signature=True",
                        "启用签名验证，并固定允许的算法和密钥。"
                    )

    def check_commercial_crypto(self, node: ast.Call, api: str, lower: str) -> None:
        """Checks Python bindings translated from the commercial CrySL rules."""
        receiver = self.receiver_name(node)

        if lower.endswith("gmssl.sm4.cryptsm4.set_key") or lower.endswith("cryptsm4.set_key"):
            key = self.arg_value(node, 0, "key")
            if receiver:
                self.object_states.setdefault(receiver, set()).add("key_initialized")
            if key.hardcoded and key.byte_length is not None:
                self.add_commercial_finding(
                    "sm4_hardcoded_key", node, api, "SM4",
                    f"SM4 密钥来自源码常量（{key.byte_length} 字节）。",
                    f"硬编码 {key.byte_length} 字节", "安全生成或受控注入的 16 字节密钥",
                    "从源码删除密钥，使用 KMS/HSM、Secret Manager 或安全随机生成。",
                    [key.source, f"{api} key参数"])
            if key.byte_length is not None and key.byte_length != 16:
                self.add_commercial_finding(
                    "sm4_key_length", node, api, "SM4",
                    f"SM4 set_key 使用了 {key.byte_length} 字节密钥。",
                    f"{key.byte_length} 字节", "16 字节（128 位）",
                    "使用严格 16 字节的 SM4 密钥。", [key.source, f"{api} key参数"])

        if lower.endswith("gmssl.sm4.cryptsm4.crypt_ecb") or lower.endswith("cryptsm4.crypt_ecb"):
            self.check_sm4_initialized(node, api, receiver)
            self.add_commercial_finding(
                "sm4_ecb", node, api, "SM4", "显式调用 SM4-ECB，违反业务数据加密策略。",
                "ECB", "带唯一 IV 的安全工作模式，并结合完整性保护",
                "避免 ECB；根据协议和标准选择 CBC/CTR 等模式并提供完整性保护。")

        if lower.endswith("gmssl.sm4.cryptsm4.crypt_cbc") or lower.endswith("cryptsm4.crypt_cbc"):
            self.check_sm4_initialized(node, api, receiver)
            iv = self.arg_value(node, 0, "iv")
            if iv.hardcoded:
                self.add_commercial_finding(
                    "sm4_fixed_iv", node, api, "SM4", "SM4-CBC IV 来自源码固定值。",
                    iv.source, "每次加密生成的新鲜 16 字节 IV",
                    "每次加密重新生成 IV，禁止在同一密钥下重复使用。",
                    [iv.source, f"{api} iv参数"])
            if iv.byte_length is not None and iv.byte_length != 16:
                self.add_commercial_finding(
                    "sm4_iv_length", node, api, "SM4", f"SM4-CBC IV 为 {iv.byte_length} 字节。",
                    f"{iv.byte_length} 字节", "16 字节",
                    "使用 16 字节 IV。", [iv.source, f"{api} iv参数"])

        if lower.endswith("gmssl.sm2.cryptsm2") or lower.endswith("sm2.cryptsm2"):
            private_key = self.arg_value(node, 0, "private_key")
            public_key = self.arg_value(node, 1, "public_key")
            mode_expr = self.arg_expr(node, 3, "mode")
            mode_value = self.resolve_value(mode_expr).value if mode_expr is not None else None
            if private_key.hardcoded and isinstance(private_key.value, str) and private_key.value:
                self.add_commercial_finding(
                    "sm2_hardcoded_private_key", node, api, "SM2", "SM2 私钥直接写在源码中。",
                    f"硬编码十六进制私钥，长度 {len(private_key.value)} 字符", "受控密钥存储或 HSM/KMS",
                    "删除源码私钥，通过受控密钥存储加载。", [private_key.source, "CryptSM2 private_key"])
            private_bytes = self.hex_byte_length(private_key.value)
            if private_bytes is not None and private_bytes != 32:
                self.add_commercial_finding(
                    "sm2_private_key_length", node, api, "SM2", f"SM2 私钥编码为 {private_bytes} 字节。",
                    f"{private_bytes} 字节", "32 字节，并进一步验证标量范围",
                    "使用合法的 256 位 SM2 私钥并验证取值范围。")
            public_bytes = self.hex_byte_length(public_key.value)
            public_text = public_key.value[2:] if isinstance(public_key.value, str) \
                and public_key.value.lower().startswith("0x") else public_key.value
            public_valid = public_bytes == 64 or (
                public_bytes == 65 and isinstance(public_text, str)
                and public_text.lower().startswith("04"))
            if public_bytes is not None and not public_valid:
                self.add_commercial_finding(
                    "sm2_public_key_length", node, api, "SM2", f"SM2 公钥编码为 {public_bytes} 字节。",
                    f"{public_bytes} 字节", "64 字节坐标或带 04 前缀的 65 字节非压缩点",
                    "使用合法 SM2 曲线公钥并验证曲线点。")
            if mode_value == 0:
                self.add_commercial_finding(
                    "sm2_ciphertext_order", node, api, "SM2", "SM2 使用 C1C2C3 密文排列。",
                    "mode=0（C1C2C3）", "mode=1（C1C3C2）",
                    "显式设置 mode=1，并确保通信双方采用相同的标准密文格式。")
            elif mode_expr is None:
                self.add_commercial_finding(
                    "sm2_mode_implicit", node, api, "SM2", "SM2 密文排列模式未显式指定，结果依赖库版本默认值。",
                    "mode 未指定", "显式 mode=1（C1C3C2）",
                    "显式设置 mode=1，避免库升级或双方默认值不同。", confidence="MEDIUM")

        if lower.endswith("gmssl.sm2.cryptsm2.sign") or lower.endswith("cryptsm2.sign") \
                or lower.endswith("gmssl.sm2.cryptsm2.sign_with_sm3") or lower.endswith("cryptsm2.sign_with_sm3"):
            random_expr = self.arg_expr(node, 1, "random_hex_str")
            random_value = self.resolve_value(random_expr)
            random_api = self.expression_name(random_expr).lower() if random_expr is not None else ""
            if random_value.hardcoded:
                self.add_commercial_finding(
                    "sm2_fixed_sign_random", node, api, "SM2", "SM2 签名随机数 k 来自固定常量。",
                    random_value.source, "每次签名独立生成的安全随机数",
                    "使用密码学安全随机源生成 [1,n-1] 范围内的随机数，禁止重复。")
            elif "gmssl.func.random_hex" in random_api or random_api.startswith("random."):
                self.add_commercial_finding(
                    "sm2_weak_sign_random", node, api, "SM2", "SM2 签名随机数来自非密码学随机接口。",
                    random_api, "密码学安全随机源",
                    "使用 secrets/SystemRandom 或经审查的密码库随机数生成器。")

        if lower.endswith("gmssl.sm3.sm3_kdf") or lower.endswith("sm3.sm3_kdf"):
            key_length = self.arg_value(node, 1, "klen").value
            if isinstance(key_length, int) and key_length <= 0:
                self.add_commercial_finding(
                    "sm3_kdf_length", node, api, "SM3", "SM3 KDF 输出长度不是正数。",
                    str(key_length), "> 0", "设置满足业务密钥长度要求的正整数。")

        if self.is_zuc_api(lower):
            key = self.arg_value(node, 0, "key")
            iv = self.arg_value(node, 1, "iv")
            if key.byte_length is not None and key.byte_length != 16:
                self.add_commercial_finding(
                    "zuc128_key_length", node, api, "ZUC-128", f"ZUC-128 密钥为 {key.byte_length} 字节。",
                    f"{key.byte_length} 字节", "16 字节", "使用 16 字节 ZUC-128 密钥。")
            if iv.byte_length is not None and iv.byte_length != 16:
                self.add_commercial_finding(
                    "zuc128_iv_length", node, api, "ZUC-128", f"ZUC-128 IV 为 {iv.byte_length} 字节。",
                    f"{iv.byte_length} 字节", "16 字节", "使用符合算法结构要求的 16 字节 IV。")

    def check_sm4_initialized(self, node: ast.Call, api: str, receiver: str) -> None:
        if receiver and "key_initialized" not in self.object_states.get(receiver, set()):
            self.add_commercial_finding(
                "sm4_order", node, api, "SM4", "SM4 在 set_key 之前执行加解密。",
                "constructed → crypt_*", "constructed → set_key → crypt_*",
                "先调用 set_key 设置密钥和加解密方向，再处理数据。")

    def add_commercial_finding(self, rule_key: str, node: ast.AST, api: str,
                               algorithm: str, message: str, actual: str,
                               expected: str, recommendation: str,
                               data_flow: list[str] | None = None,
                               confidence: str = "HIGH") -> None:
        rule = COMMERCIAL_RULES.get(rule_key, {})
        self.add_finding(
            node, rule.get("id", f"PY-GM-{rule_key.upper()}"),
            rule.get("title", rule_key), rule.get("severity", "HIGH"),
            rule.get("category", "COMMERCIAL_CRYPTO"), algorithm, api,
            message, actual, expected, recommendation, confidence, data_flow)

    @staticmethod
    def hex_byte_length(value: Any) -> int | None:
        if not isinstance(value, str) or not value:
            return None
        text = value[2:] if value.lower().startswith("0x") else value
        if not re.fullmatch(r"[0-9a-fA-F]+", text) or len(text) % 2 != 0:
            return None
        return len(text) // 2

    @staticmethod
    def is_zuc_api(lower: str) -> bool:
        leaf = lower.rsplit(".", 1)[-1]
        return "zuc" in lower and leaf in {"zuc", "zuc128", "zuc_128", "zuc_encrypt", "zuc_eea3", "eea3"}

    @staticmethod
    def receiver_name(node: ast.Call) -> str:
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            return node.func.value.id
        return ""

    def check_key(self, node: ast.Call, api: str, algorithm: str,
                  value: ResolvedValue, allowed_lengths: set[int]) -> None:
        if value.hardcoded and value.byte_length is not None:
            self.add_finding(
                node, "PY-CRYPTO-004", "密码密钥硬编码", "HIGH", "HARDCODED_KEY",
                algorithm, api, f"{algorithm} 密钥来自源码常量（{value.byte_length} 字节）。",
                f"硬编码 {value.byte_length} 字节", "密钥管理系统、环境注入或安全随机生成",
                "删除源码中的密钥，通过 KMS/HSM、密钥文件权限控制或安全配置注入。",
                data_flow=[value.source, f"{api} key参数"]
            )
        length = value.byte_length
        if length is not None and length not in allowed_lengths:
            expected = "/".join(str(item) for item in sorted(allowed_lengths)) + " 字节"
            self.add_finding(
                node, "PY-CRYPTO-005" if algorithm == "AES" else "PY-CRYPTO-006",
                f"{algorithm} 密钥长度不正确", "HIGH", "KEY_LENGTH", algorithm, api,
                f"检测到 {length} 字节 {algorithm} 密钥。",
                f"{length} 字节", expected, f"使用 {expected} 的 {algorithm} 密钥。",
                data_flow=[value.source, f"{api} key参数"]
            )

    def check_iv(self, node: ast.Call, api: str, algorithm: str,
                 value: ResolvedValue, expected_length: int, mode: str) -> None:
        if value.kind == "unknown":
            return
        if value.hardcoded:
            self.add_finding(
                node, "PY-CRYPTO-007", "IV/Nonce 使用固定值", "HIGH", "FIXED_IV",
                algorithm, api, f"{mode or algorithm} 的 IV/Nonce 来自源码常量。",
                value.source, "每次加密生成的新鲜随机值",
                "使用 secrets.token_bytes() 或 os.urandom() 为每次加密生成新的 IV/Nonce。",
                data_flow=[value.source, f"{api} IV/Nonce参数"]
            )
        length = value.byte_length
        if length is not None and length != expected_length:
            self.add_finding(
                node, "PY-CRYPTO-008", "IV 长度不正确", "HIGH", "IV_LENGTH",
                algorithm, api, f"检测到 {length} 字节 IV。",
                f"{length} 字节", f"{expected_length} 字节",
                f"使用 {expected_length} 字节 IV。"
            )

    def check_nonce(self, node: ast.Call, api: str, algorithm: str, value: ResolvedValue) -> None:
        if value.hardcoded:
            self.add_finding(
                node, "PY-CRYPTO-007", "IV/Nonce 使用固定值", "CRITICAL", "FIXED_NONCE",
                algorithm, api, "GCM nonce 来自源码常量，重复使用会破坏机密性和完整性。",
                value.source, "同一密钥下唯一的 nonce", "每次加密生成唯一 nonce，推荐 12 字节。"
            )
        length = value.byte_length
        if length is not None and length != 12:
            self.add_finding(
                node, "PY-CRYPTO-008", "GCM nonce 长度偏离推荐值", "MEDIUM", "NONCE_LENGTH",
                algorithm, api, f"检测到 {length} 字节 GCM nonce。",
                f"{length} 字节", "推荐 12 字节", "使用 12 字节唯一 nonce。"
            )

    def check_secret_assignment(self, name: str, value: ResolvedValue, node: ast.AST) -> None:
        if not SECRET_NAME.search(name) or not value.hardcoded:
            return
        length = value.byte_length
        if length is None or length < 4:
            return
        self.add_finding(
            node, "PY-CRYPTO-015", "硬编码凭证或密码材料", "HIGH", "HARDCODED_SECRET",
            "SECRET", "assignment", f"变量 {name} 被赋予源码常量。",
            f"{name}（{length} 字节）", "外部安全配置或密钥管理系统",
            "从源码中删除凭证，通过环境变量、Secret Manager、KMS/HSM 或受控配置提供。",
            data_flow=[value.source, name]
        )

    def add_finding(self, node: ast.AST, rule_id: str, title: str, severity: str,
                    category: str, algorithm: str, api: str, message: str,
                    actual: str, expected: str, recommendation: str,
                    confidence: str = "HIGH", data_flow: list[str] | None = None) -> None:
        line = getattr(node, "lineno", 0)
        column = getattr(node, "col_offset", 0) + 1
        key = (rule_id, line, column, api)
        if key in self.seen:
            return
        self.seen.add(key)
        evidence = ast.get_source_segment(self.source, node) or self.line_text(line)
        try:
            relative = str(self.file_path.relative_to(self.project_root))
        except ValueError:
            relative = str(self.file_path)
        self.findings.append(Finding(
            rule_id, title, severity, category, algorithm, relative.replace("\\", "/"),
            line, column, api or "unknown", message, actual, expected,
            evidence.strip()[:500], recommendation, confidence, data_flow or []
        ))

    def line_text(self, line: int) -> str:
        lines = self.source.splitlines()
        return lines[line - 1].strip() if 0 < line <= len(lines) else ""

    def canonical(self, name: str) -> str:
        if not name:
            return ""
        first, *rest = name.split(".")
        replacement = self.callable_aliases.get(first) or self.object_types.get(first) or self.aliases.get(first)
        if replacement:
            return ".".join([replacement, *rest]) if rest else replacement
        return name

    def expression_name(self, node: ast.AST | None) -> str:
        if node is None:
            return ""
        if isinstance(node, ast.Name):
            return self.canonical(node.id)
        if isinstance(node, ast.Attribute):
            base = self.expression_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        if isinstance(node, ast.Call):
            return self.call_name(node)
        if isinstance(node, ast.Constant):
            return str(node.value)
        return ""

    def call_name(self, node: ast.Call) -> str:
        return self.expression_name(node.func)

    def resolve_value(self, node: ast.AST | None) -> ResolvedValue:
        if node is None:
            return ResolvedValue()
        if isinstance(node, ast.Constant):
            return ResolvedValue(node.value, type(node.value).__name__, self.render(node), node.lineno, True)
        if isinstance(node, ast.Name):
            return self.lookup(node.id)
        if isinstance(node, (ast.List, ast.Tuple)):
            values = [self.resolve_value(item) for item in node.elts]
            if all(isinstance(item.value, int) for item in values):
                raw = [item.value for item in values]
                return ResolvedValue(raw, "byte-sequence", self.render(node), node.lineno, True)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.resolve_value(node.left), self.resolve_value(node.right)
            if left.hardcoded and right.hardcoded:
                try:
                    return ResolvedValue(left.value + right.value, "constant", self.render(node), node.lineno, True)
                except TypeError:
                    pass
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            left, right = self.resolve_value(node.left), self.resolve_value(node.right)
            if left.hardcoded and right.hardcoded:
                try:
                    return ResolvedValue(left.value * right.value, "constant", self.render(node), node.lineno, True)
                except TypeError:
                    pass
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            operand = self.resolve_value(node.operand)
            if isinstance(operand.value, (int, float)):
                return ResolvedValue(-operand.value, "number", self.render(node), node.lineno, True)
        if isinstance(node, ast.Call):
            api = self.call_name(node).lower()
            if api.endswith(".encode") and isinstance(node.func, ast.Attribute):
                base = self.resolve_value(node.func.value)
                if isinstance(base.value, str):
                    return ResolvedValue(base.value.encode("utf-8"), "bytes", self.render(node), node.lineno, base.hardcoded)
            if api.endswith("bytes.fromhex") or api.endswith("bytearray.fromhex"):
                arg = self.arg_value(node, 0).value
                if isinstance(arg, str):
                    try:
                        return ResolvedValue(bytes.fromhex(arg), "bytes", self.render(node), node.lineno, True)
                    except ValueError:
                        pass
            if api in {"os.urandom", "secrets.token_bytes"}:
                length = self.arg_value(node, 0).value
                return ResolvedValue(bytes(length) if isinstance(length, int) and 0 <= length <= 1_000_000 else None,
                                     "secure-random", self.render(node), node.lineno, False)
            if api.startswith("random."):
                return ResolvedValue(None, "weak-random", self.render(node), node.lineno, False)
        return ResolvedValue(source=self.render(node), line=getattr(node, "lineno", 0))

    def resolve_mapping(self, node: ast.AST) -> dict[str, Any]:
        if not isinstance(node, ast.Dict):
            return {}
        result: dict[str, Any] = {}
        for key, value in zip(node.keys, node.values):
            resolved_key = self.resolve_value(key).value
            if isinstance(resolved_key, str):
                result[resolved_key] = self.resolve_value(value).value
        return result

    def arg_expr(self, node: ast.Call, index: int, *names: str) -> ast.AST | None:
        for keyword in node.keywords:
            if keyword.arg in names:
                return keyword.value
        return node.args[index] if len(node.args) > index else None

    def arg_value(self, node: ast.Call, index: int, *names: str) -> ResolvedValue:
        return self.resolve_value(self.arg_expr(node, index, *names))

    def render(self, node: ast.AST) -> str:
        return (ast.get_source_segment(self.source, node) or "unknown").strip()[:300]

    def target_names(self, node: ast.AST) -> Iterable[str]:
        if isinstance(node, ast.Name):
            yield node.id
        elif isinstance(node, (ast.Tuple, ast.List)):
            for item in node.elts:
                yield from self.target_names(item)

    def assignment_target_name(self, node: ast.AST) -> str:
        parent = getattr(node, "_parent", None)
        if isinstance(parent, (ast.Assign, ast.AnnAssign)):
            target = parent.targets[0] if isinstance(parent, ast.Assign) else parent.target
            return next(iter(self.target_names(target)), "")
        return ""

    @staticmethod
    def is_pycryptodome_aes_new(lower: str) -> bool:
        return lower.endswith("crypto.cipher.aes.new") or lower.endswith("cryptodome.cipher.aes.new")


def attach_parents(tree: ast.AST) -> None:
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child._parent = parent  # type: ignore[attr-defined]


def iter_python_files(root: Path) -> Iterable[Path]:
    if root.is_file() and root.suffix.lower() == ".py":
        yield root
        return
    for current, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in EXCLUDED_DIRS]
        for name in files:
            if name.lower().endswith(".py"):
                yield Path(current) / name


def analyze_project(project: Path) -> dict[str, Any]:
    project = project.resolve()
    findings: list[Finding] = []
    parse_errors: list[dict[str, Any]] = []
    files = list(iter_python_files(project))
    root = project if project.is_dir() else project.parent

    for file_path in files:
        try:
            source = file_path.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError:
            try:
                source = file_path.read_text(encoding="gb18030")
            except Exception as exc:  # pragma: no cover - rare encoding failures
                parse_errors.append({"file": str(file_path), "message": str(exc)})
                continue
        except OSError as exc:
            parse_errors.append({"file": str(file_path), "message": str(exc)})
            continue
        try:
            tree = ast.parse(source, filename=str(file_path), type_comments=True)
            attach_parents(tree)
            findings.extend(PythonFileAnalyzer(root, file_path, source).analyze(tree))
        except SyntaxError as exc:
            parse_errors.append({
                "file": str(file_path), "line": exc.lineno or 0,
                "message": exc.msg,
            })

    findings.sort(key=lambda item: (item.file, item.line, item.ruleId))
    by_rule: dict[str, int] = {}
    by_algorithm: dict[str, int] = {}
    for finding in findings:
        by_rule[finding.ruleId] = by_rule.get(finding.ruleId, 0) + 1
        by_algorithm[finding.algorithm] = by_algorithm.get(finding.algorithm, 0) + 1

    return {
        "schemaVersion": "1.0",
        "engine": "python-crypto-analyzer",
        "status": "PARTIAL" if parse_errors else "SUCCESS",
        "project": str(project),
        "filesScanned": len(files),
        "findingCount": len(findings),
        "parseErrorCount": len(parse_errors),
        "commercialRuleCount": len(COMMERCIAL_RULES),
        "commercialRuleIds": sorted(
            rule.get("id", key) for key, rule in COMMERCIAL_RULES.items()
        ),
        "ruleStats": by_rule,
        "algorithmStats": by_algorithm,
        "findings": [asdict(item) for item in findings],
        "parseErrors": parse_errors,
    }


def stage_eligible(project: Path, eligible: list[Path], work: Path) -> Path:
    root = project if project.is_dir() else project.parent
    staged = work / "eligible-source"
    if staged.exists():
        shutil.rmtree(staged)
    staged.mkdir(parents=True, exist_ok=True)
    for source in eligible:
        try:
            relative = source.resolve().relative_to(root.resolve())
        except ValueError:
            relative = Path(source.name)
        target = staged / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    return staged


def relative_file_rules(project: Path, file_rules: dict[str, list[str]]) -> dict[str, list[str]]:
    root = project if project.is_dir() else project.parent
    result: dict[str, list[str]] = {}
    for raw, rule_ids in file_rules.items():
        path = Path(raw)
        try:
            key = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            key = path.name
        result[key] = rule_ids
    return result


def filter_flow_sources(sources: list[Path], rules: list[dict[str, Any]]) -> dict[str, Any]:
    file_rules = {
        path: matching_rule_ids(imports_for_file(path), rules)
        for path in sources
    }
    active_ids = {rule_id for values in file_rules.values() for rule_id in values}
    return {
        "eligible": [path for path in sources if file_rules[path]],
        "activeRules": [rule for rule in rules if str(rule.get("ID", "")) in active_ids],
        "fileRules": {str(path): sorted(values) for path, values in file_rules.items() if values},
    }


def main() -> int:
    total_started = time.perf_counter()
    timings: dict[str, float] = {}
    parser = argparse.ArgumentParser(description="Analyze Python cryptographic API misuse")
    parser.add_argument("--project", required=True, help="Python source file or project directory")
    parser.add_argument("--output", help="Write JSON result to this file; stdout when omitted")
    parser.add_argument("--cpg-mode", choices=("auto", "required", "off"), default="required",
                        help="Joern mode: required by default; auto explicitly enables AST fallback")
    parser.add_argument("--joern-home", help="Directory containing joern.bat and joern-parse.bat")
    parser.add_argument("--cpg-work-dir", help="Directory for cpg.bin, fact JSON and Joern logs")
    parser.add_argument("--cpg-timeout", type=int, default=600, help="Timeout for each Joern phase")
    args = parser.parse_args()

    project = Path(args.project)
    if not project.exists():
        print(json.dumps({"status": "FAILED", "message": f"project not found: {project}"}, ensure_ascii=False))
        return 2

    output_path = Path(args.output).resolve() if args.output else None
    cpg_work = Path(args.cpg_work_dir).resolve() if args.cpg_work_dir else (
        output_path.parent / "joern-cpg" if output_path else Path.cwd() / ".joern-cpg-work"
    )
    phase_started = time.perf_counter()
    discovered = list(iter_python_files(project))
    timings["sourceDiscoverySeconds"] = _elapsed(phase_started)
    phase_started = time.perf_counter()
    semantic_rules = load_semantic_rules()
    try:
        flow_rules = load_flow_rules([
            Path(__file__).resolve().parent / "rules" / "data_protection",
            Path(__file__).resolve().parent / "rules" / "authentication",
        ])
    except FlowRuleError as exc:
        print(json.dumps({"status": "FAILED", "message": f"安全流规则加载失败: {exc}"}, ensure_ascii=False))
        return 3
    timings["ruleLoadingSeconds"] = _elapsed(phase_started)
    phase_started = time.perf_counter()
    filtered = filter_sources(project.resolve(), discovered, semantic_rules)
    flow_filtered = filter_flow_sources(discovered, flow_rules)
    eligible = list(dict.fromkeys([*filtered["eligible"], *flow_filtered["eligible"]]))
    active_rules = filtered["activeRules"]
    active_flow_rules = flow_filtered["activeRules"]
    timings["importFilteringSeconds"] = _elapsed(phase_started)
    if catalog_path(project).is_file():
        os.environ["CRYPTO_SENSITIVE_CATALOG"] = str(catalog_path(project).resolve())
        eligible = discovered
    else:
        eligible = list(dict.fromkeys([*eligible, *authorization_sources(discovered)]))
    if not eligible:
        timings["totalSeconds"] = _elapsed(total_started)
        result = {
            "schemaVersion": "1.2", "engine": "python-crypto-analyzer", "status": "SKIPPED",
            "message": "发现Python源码，但没有文件import当前协议规则覆盖的密码库",
            "project": str(project.resolve()), "analysisMode": "IMPORT_FILTER_SKIPPED",
            "filesDiscovered": len(discovered), "filesScanned": 0,
            "filesSkippedByLibraryFilter": len(discovered), "matchedLibraries": [],
            "libraryFilteredFiles": {}, "fileRuleMatches": {}, "filterMode": "CRYSL_AND_SECURITY_FLOW_SPEC_IMPORT",
            "findingCount": 0, "parseErrorCount": 0, "semanticRuleCount": 0,
            "commercialRuleCount": len(COMMERCIAL_RULES), "commercialRuleIds": [],
            "cpgStatus": "SKIPPED", "cpgMessage": "未命中规则库，未启动Joern",
            "cpgStats": {}, "cpgArtifacts": {}, "protocolStats": {},
            "timings": timings,
            "ruleStats": {}, "algorithmStats": {}, "findings": [], "parseErrors": [],
        }
        enrich(result, project, "python")
        payload = json.dumps(result, ensure_ascii=False, indent=2)
        if args.output:
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(payload, encoding="utf-8")
        else:
            print(payload)
        return 0
    phase_started = time.perf_counter()
    analysis_project = stage_eligible(project.resolve(), eligible, cpg_work)
    staged_file_rules = relative_file_rules(project.resolve(), filtered["fileRules"])
    staged_flow_file_rules = relative_file_rules(project.resolve(), flow_filtered["fileRules"])
    timings["sourceStagingSeconds"] = _elapsed(phase_started)
    phase_started = time.perf_counter()
    result = analyze_project(analysis_project)
    timings["astEnrichmentSeconds"] = _elapsed(phase_started)
    result.update({
        "schemaVersion": "1.2", "project": str(project.resolve()),
        "filesDiscovered": len(discovered), "filesScanned": len(eligible),
        "filesSkippedByLibraryFilter": len(discovered) - len(eligible),
        "matchedLibraries": filtered["matchedLibraries"],
        "libraryFilteredFiles": filtered["fileLibraries"],
        "fileRuleMatches": {
            path: sorted(set(filtered["fileRules"].get(path, [])) | set(flow_filtered["fileRules"].get(path, [])))
            for path in set(filtered["fileRules"]) | set(flow_filtered["fileRules"])
        },
        "filterMode": "CRYSL_AND_SECURITY_FLOW_SPEC_IMPORT",
    })
    cpg = {"status": "SKIPPED", "message": "CPG已关闭", "facts": {}, "stats": {}, "artifacts": {}}
    protocol = {"findings": [], "stats": {"semanticRuleCount": len(active_rules)}}
    security_flow = {"findings": [], "stats": {"securityFlowRuleCount": len(active_flow_rules)}}
    if args.cpg_mode != "off":
        phase_started = time.perf_counter()
        cpg = build_cpg_facts(analysis_project, cpg_work, args.joern_home, args.cpg_timeout)
        timings["joernTotalSeconds"] = _elapsed(phase_started)
        if cpg.get("status") == "SUCCESS":
            phase_started = time.perf_counter()
            protocol = analyze_protocols(analysis_project, cpg.get("facts"), rules=active_rules,
                                         file_rule_ids=staged_file_rules)
            timings["protocolAnalysisSeconds"] = _elapsed(phase_started)
            phase_started = time.perf_counter()
            security_flow = analyze_security_flows(cpg.get("facts"), active_flow_rules,
                                                   staged_flow_file_rules)
            timings["securityFlowAnalysisSeconds"] = _elapsed(phase_started)
        elif args.cpg_mode == "auto":
            phase_started = time.perf_counter()
            protocol = analyze_protocols(analysis_project, None, rules=active_rules,
                                         file_rule_ids=staged_file_rules)
            timings["protocolAnalysisSeconds"] = _elapsed(phase_started)
        # AST columns are one-based; protocol findings use the AST zero-based offset.
        ast_by_call = {(f["file"], f["line"], f["column"], f["ruleId"]): f for f in result["findings"]}
        covered = set()
        for finding in security_flow["findings"]:
            if finding["ruleId"] == "PY-JWT-VALIDATION-SIGNATURE-DISABLED":
                key = (finding["file"], finding["line"], finding["column"], "PY-CRYPTO-014")
                if key in ast_by_call and ast_by_call[key]["actual"] == "verify_signature=False":
                    covered.add(key)
        ranks = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        for finding in protocol["findings"]:
            key = (finding["file"], finding["line"], finding["column"] + 1, finding.get("equivalentAstRule"))
            match = ast_by_call.get(key)
            if match:
                covered.add(key)
                if match["ruleId"].startswith("PY-GM-"):
                    # Keep the public commercial rule identifier and the protocol evidence.
                    finding["ruleId"] = match["ruleId"]
                if ranks.get(match["severity"], 0) > ranks.get(finding["severity"], 0):
                    finding["severity"] = match["severity"]
        result["findings"] = [f for f in result["findings"]
                              if (f["file"], f["line"], f["column"], f["ruleId"]) not in covered]
        result["findings"].extend(protocol["findings"])
        result["findings"].extend(security_flow["findings"])
        result["findings"] = list({
            (item.get("ruleId", ""), item.get("file", ""), item.get("line", 0),
             item.get("column", 0), item.get("message", "")): item
            for item in result["findings"]
        }.values())
        result["findings"].sort(key=lambda item: (item.get("file", ""), item.get("line", 0), item.get("ruleId", "")))
        result["findingCount"] = len(result["findings"])
        result["ruleStats"] = {}
        result["algorithmStats"] = {}
        for finding in result["findings"]:
            rule_id = finding.get("ruleId", "unknown")
            algorithm = finding.get("algorithm", "unknown")
            result["ruleStats"][rule_id] = result["ruleStats"].get(rule_id, 0) + 1
            result["algorithmStats"][algorithm] = result["algorithmStats"].get(algorithm, 0) + 1
    if cpg.get("status") == "SUCCESS":
        result["analysisMode"] = "JOERN_CPG(AST+CFG+CALL_GRAPH+DDG)+CRYSL_SEMANTICS"
    elif args.cpg_mode == "required":
        result["analysisMode"] = "JOERN_CPG_REQUIRED_FAILED"
    elif args.cpg_mode == "auto":
        result["analysisMode"] = "AST_FALLBACK"
    else:
        result["analysisMode"] = "AST_ONLY"
    result["cpgStatus"] = cpg.get("status")
    result["cpgMessage"] = cpg.get("message")
    result["cpgStats"] = cpg.get("stats", {})
    result["cpgArtifacts"] = cpg.get("artifacts", {})
    result["semanticRuleCount"] = protocol.get("stats", {}).get("semanticRuleCount", len(active_rules)) + len(active_flow_rules)
    result["protocolStats"] = {**protocol.get("stats", {}), "securityFlow": security_flow.get("stats", {})}
    timings["joernParseSeconds"] = float(result["cpgStats"].get("parseSeconds", 0) or 0)
    timings["joernQuerySeconds"] = float(result["cpgStats"].get("querySeconds", 0) or 0)
    if args.cpg_mode == "required" and cpg.get("status") != "SUCCESS":
        result["status"] = "FAILED"
        result["message"] = "Joern CPG是必需分析阶段，未生成完整图，检测结果不作为完整报告：" + str(cpg.get("message", ""))
    elif cpg.get("status") == "FAILED":
        result["status"] = "PARTIAL"
        result["message"] = "AST与降级语义检查完成，但Joern CPG失败：" + str(cpg.get("message", ""))
    elif cpg.get("status") == "SUCCESS":
        result["message"] = "Joern已生成AST、CFG、调用图和DDG，CrySL式协议语义检查完成"
    else:
        result["message"] = "AST检查完成，CPG已关闭"
    timings["totalSeconds"] = _elapsed(total_started)
    result["timings"] = timings
    enrich(result, project, "python")
    payload = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(payload, encoding="utf-8")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
