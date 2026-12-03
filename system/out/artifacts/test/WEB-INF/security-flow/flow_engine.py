"""Joern-CPG security-flow analysis with CrySL-inspired predicates.

Rules describe boundary events instead of one API object's typestate:
SOURCES create ``sensitive`` facts, PROTECTORS ENSURE protection predicates,
SINKS REQUIRE those predicates, and authentication SUCCESS events REQUIRE a
prior verifier with sufficient strength.
"""

from __future__ import annotations

import re
from collections import deque
from pathlib import Path
from typing import Any


def _text(call: dict[str, Any]) -> str:
    return " ".join(str(call.get(key, "")) for key in ("name", "methodFullName", "code"))


def _matches(event: dict[str, Any], call: dict[str, Any]) -> bool:
    # CrySL events match invoked APIs, not arbitrary text in the whole call.
    # Looking at `code` here made import/assignment nodes look like successful
    # authentication calls (for example `login_user = ...`).
    api = " ".join(str(call.get(key, "")) for key in ("name", "methodFullName")).strip()
    if not api:
        api = str(call.get("code", ""))
    elif event.get("matchCode", False):
        # Some source APIs expose received data as a property/field rather
        # than as an ordinary invocation (for example requests.Response.text,
        # Django request.body, or a C++ row subscript).  Code matching is
        # opt-in so authentication and protocol events keep the stricter API-
        # only behaviour that prevents assignment/import false positives.
        api = f"{api} {call.get('code', '')}"
    for index, pattern in event.get("argumentPatterns", {}).items():
        if not any(str(a.get("index")) == index and re.fullmatch(pattern, str(a.get("code", "")), re.I)
                   for a in call.get("arguments", [])):
            return False
    pattern = str(event.get("api", r"$^"))
    # Match a fully anchored API against each canonical name too. Joining
    # name and methodFullName alone makes ^function$ impossible to match.
    if event.get("matchCode"):
        return bool(re.search(pattern, api, re.I))
    names = (api, str(call.get("name", "")), str(call.get("methodFullName", "")))
    return any(re.search(pattern, value, re.I) for value in names)


def _arguments(call: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(call.get("arguments", []), key=lambda item: int(item.get("index", 0)))


class SecurityFlowEngine:
    def __init__(self, facts: dict[str, Any], rules: list[dict[str, Any]],
                 file_rule_ids: dict[str, list[str]] | None = None):
        self.facts = facts or {}
        # Resolve a callback only when its complete exported CFG consists of
        # the literal and its immediate return. Conditional callbacks stay unknown.
        callback_edges = {}
        for edge in self.facts.get("cfgEdges", []):
            name = edge.get("method", "")
            if "<lambda>" in name:
                callback_edges.setdefault((edge.get("file"), name), []).append(edge)
        self.true_callbacks = {
            key for key, edges in callback_edges.items()
            if len(edges) == 1 and edges[0].get("sourceCode") == "true"
            and edges[0].get("targetCode", "").strip() == "return true;"
        }
        self.rules = rules
        self.file_rule_ids = {
            str(path).replace("\\", "/").lower(): set(ids)
            for path, ids in (file_rule_ids or {}).items()
        }
        self.basename_rule_ids: dict[str, set[str]] = {}
        for path, rule_ids in self.file_rule_ids.items():
            self.basename_rule_ids.setdefault(Path(path).name.lower(), set()).update(rule_ids)
        self.allowed_rule_cache: dict[str, set[str]] = {}
        self.calls = [item for item in self.facts.get("calls", []) if not str(item.get("name", "")).startswith("<meta>")]
        self.ddg: dict[str, list[str]] = {}
        self.cfg: dict[str, list[str]] = {}
        self.node_code: dict[str, str] = {}
        self.call_by_id = {str(call.get("id", "")): call for call in self.calls}
        self.calls_by_method: dict[str, list[dict[str, Any]]] = {}
        for call in self.calls:
            self.calls_by_method.setdefault(str(call.get("caller", "")), []).append(call)
            self.node_code[str(call.get("id", ""))] = str(call.get("code", ""))
            for argument in _arguments(call):
                self.node_code[str(argument.get("id", ""))] = str(argument.get("code", ""))
        for values in self.calls_by_method.values():
            values.sort(key=lambda item: (int(item.get("line", 0)), int(item.get("column", 0))))
        for collection in (self.facts.get("literals", []), self.facts.get("identifiers", [])):
            for node in collection:
                self.node_code[str(node.get("id", ""))] = str(node.get("code", ""))
        for edge in self.facts.get("ddgEdges", []):
            source, target = str(edge.get("source", "")), str(edge.get("target", ""))
            if source and target:
                self.ddg.setdefault(source, []).append(target)
                self.node_code.setdefault(source, str(edge.get("sourceCode", "")))
                self.node_code.setdefault(target, str(edge.get("targetCode", "")))
        for edge in self.facts.get("cfgEdges", []):
            source, target = str(edge.get("source", "")), str(edge.get("target", ""))
            if source and target:
                self.cfg.setdefault(source, []).append(target)
        self.cfg_back = {}
        for source, targets in self.cfg.items():
            for target in targets:
                self.cfg_back.setdefault(target, []).append(source)
        self.entries = {(m.get("file"), m.get("fullName")): set(map(str, m.get("cfgEntries", [])))
                        for m in self.facts.get("methods", [])}
        self.alias_origins = {}
        self.exits = {key: set() for key in self.entries}
        for edge in self.facts.get("cfgEdges", []):
            target = str(edge["target"])
            key = (edge.get("file"), edge.get("method"))
            if target not in self.cfg and key in self.exits:
                self.exits[key].add(target)
        self.callees: dict[str, list[str]] = {}
        for edge in self.facts.get("callEdges", []):
            self.callees.setdefault(str(edge.get("callId", "")), []).append(str(edge.get("callee", "")))
        self.method_callees: dict[str, set[str]] = {}
        for method, calls in self.calls_by_method.items():
            targets = self.method_callees.setdefault(method, set())
            for call in calls:
                targets.update(item for item in self.callees.get(str(call.get("id", "")), []) if item)
        self.method_reach_cache: dict[tuple[tuple[str, ...], str, int], bool] = {}
        self.unsafe_verifiers = set()
        self.key_observations = []
        self.findings: list[dict[str, Any]] = []
        self.path_count = 0
        self.protected_path_count = 0
        self.auth_success_count = 0

    def analyze(self) -> dict[str, Any]:
        for rule in self.rules:
            if "JWT_INPUTS" in rule:
                self._jwt_inputs(rule)
        for rule in self.rules:
            calls = [call for call in self.calls if self._rule_allowed(rule, str(call.get("file", "")))]
            self._direct_checks(rule, calls)
            if rule.get("LOCAL_CONSTANT_SUCCESS"):
                self._local_success(rule, calls)
            if "RSA_COMPONENTS" in rule:
                self._raw_rsa(rule, calls)
            if "KEY_EVENTS" in rule:
                self._key_lifecycle(rule, calls)
            if "JWT_CLAIMS" in rule:
                self._jwt_claims(rule, calls)
            if rule.get("DOWNGRADE"):
                self._downgrades(rule)
            self._order_checks(rule, calls)
            for check in rule.get("EMPTY_METHODS", []):
                for method in self.facts.get("methods", []):
                    if (method.get("emptyBody") and re.search(check["signature"], method.get("fullName", ""))
                            and self._rule_allowed(rule, method.get("file", ""))):
                        self._finding(rule, method, check["id"], "HIGH", check["title"], check["message"],
                                      method["fullName"], check["expected"], [method["fullName"]], "HIGH-CPG-AST")
            for protocol in rule.get("CONNECTION_CHECKS", []):
                self._connection_check(rule, protocol, calls)
            if str(rule.get("CATEGORY", "")).upper() == "DATA_PROTECTION":
                self._data_flows(rule, calls)
            elif str(rule.get("CATEGORY", "")).upper() == "AUTHENTICATION":
                self._authentication(rule, calls)
        unique = {
            (item["ruleId"], item["file"], item["line"], item["message"]): item
            for item in self.findings
        }
        findings = sorted(unique.values(), key=lambda item: (item["file"], item["line"], item["ruleId"]))
        return {"findings": findings, "stats": {
            "keyLifecycleEvidence": self.key_observations,
            "securityFlowRuleCount": len(self.rules),
            "securityFlowFindingCount": len(findings),
            "dataPathCount": self.path_count,
            "protectedDataPathCount": self.protected_path_count,
            "authenticationSuccessCount": self.auth_success_count,
            "ddgEdgeCount": sum(len(items) for items in self.ddg.values()),
        }}

    def _rule_allowed(self, rule: dict[str, Any], filename: str) -> bool:
        if not self.file_rule_ids:
            return True
        normalized = filename.replace("\\", "/").lower()
        allowed = self.allowed_rule_cache.get(normalized)
        if allowed is None:
            allowed = set(self.basename_rule_ids.get(Path(normalized).name.lower(), set()))
            for path, rule_ids in self.file_rule_ids.items():
                if normalized.endswith(path):
                    allowed.update(rule_ids)
            self.allowed_rule_cache[normalized] = allowed
        return str(rule.get("ID", "")) in allowed

    def _direct_checks(self, rule: dict[str, Any], calls: list[dict[str, Any]]) -> None:
        for check in rule.get("CONSTRAINTS", []):
            for call in calls:
                if not _matches(check, call):
                    continue
                if check.get("receiverFactory") and not re.search(check["receiverType"], call.get("methodFullName", "")):
                    receiver = self._definition(call, self._argument(call, 0))
                    visited = set()
                    while receiver and receiver["name"] in check["builderSteps"] and receiver["id"] not in visited:
                        visited.add(receiver["id"])
                        receiver = self._definition(receiver, self._argument(receiver, 0))
                    if not receiver or not _matches({"api": check["receiverFactory"]}, receiver):
                        continue
                code = str(call.get("code", ""))
                arguments = _arguments(call)
                argument_index = check.get("argument")
                subject = code
                if isinstance(argument_index, int) and 0 <= argument_index < len(arguments):
                    subject = str(arguments[argument_index].get("code", ""))
                kind = str(check.get("kind", "FORBID_REGEX")).upper()
                pattern = str(check.get("pattern", ""))
                violation = False
                proven = True
                if kind == "REVIEW_USAGE":
                    self._finding(rule, call, "REVIEW", "MEDIUM", "需核验底层密码原语用途",
                                  check["message"], code, "核实业务明文是否直接作为分组输入",
                                  [code], "MEDIUM-CPG-SEMANTIC")
                    continue
                if kind == "FORBIDDEN_CALL":
                    violation = True
                elif kind == "NON_NULL":
                    arg = self._argument(call, check["argumentIndex"])
                    if not arg:
                        continue
                    subject = arg.get("code", "")
                    seen = set()
                    while subject not in seen:
                        seen.add(subject)
                        if subject == "null":
                            violation = True
                            break
                        definition = self._definition(call, arg)
                        if definition and definition.get("name") == "<operator>.cast":
                            arg = self._argument(definition, 2)
                        else:
                            origins = self._origins_at(call, subject)
                            if len(origins) != 1:
                                break
                            origin, node = next(iter(origins))
                            if origin != "definition":
                                break
                            call_site = self.call_by_id[node]
                            arg = self._argument(call_site, 2)
                        subject = arg.get("code", "")
                        if not subject:
                            break
                elif kind == "LITERAL_ARGUMENTS":
                    violation = True
                    for index, expression in check["values"].items():
                        arg = self._argument(call, int(index))
                        value = arg.get("code", "")
                        origins = self._origins_at(call, value) if value.isidentifier() else set()
                        if len(origins) == 1:
                            source, node = next(iter(origins))
                            value = self._argument_code(self.call_by_id[node], 2) if source == "definition" else node
                        if not re.fullmatch(expression, value):
                            violation = False
                            break
                elif kind == "PASSWORD_DIGEST":
                    # Quoted labels and arbitrary method names are not password inputs.
                    violation = bool(re.fullmatch(check["passwordExpression"], subject.strip(), re.I))
                elif kind == "CONSTANT_FIELD_WRITE" and len(arguments) == 2:
                    lhs = str(arguments[0].get("code", ""))
                    rhs = str(arguments[1].get("code", ""))
                    child = self.call_by_id.get(str(arguments[1].get("id")), {})
                    if str(child.get("methodFullName", "")).startswith("java.lang.String.getBytes:"):
                        receiver = _arguments(child)
                        rhs = str(receiver[0]["code"]) if receiver else rhs
                    violation = bool(re.fullmatch(check["field"], lhs, re.I)
                                     and re.fullmatch(check["constant"], rhs))
                    subject = f"{lhs} <- {rhs}"
                elif kind == "FORBID_REGEX":
                    violation = bool(re.search(pattern, subject, re.I))
                elif kind == "FORBID_TRUE_CALLBACK":
                    violation = (call.get("file"), subject) in self.true_callbacks
                elif kind == "REQUIRE_REGEX":
                    violation = not bool(re.search(pattern, subject, re.I))
                elif kind == "REQUIRE_HTTPS":
                    violation = bool(re.search(r"http://", subject, re.I))
                    proven = violation or bool(re.search(r"https://", subject, re.I))
                if violation or (not proven and check.get("reportUnknown", False)):
                    suffix = "CONSTRAINT" if violation else "UNPROVEN"
                    self._finding(rule, call, suffix,
                                  str(check.get("severity", "HIGH" if violation else "MEDIUM")),
                                  str(check.get("title", "安全约束不满足")),
                                  str(check.get("message", "调用参数不符合安全要求")),
                                  subject, str(check.get("expected", pattern)),
                                  [f"CPG-CALL {call.get('id')}: {code}"],
                                  confidence="HIGH-CPG-SEMANTIC" if violation else "MEDIUM-UNPROVEN")

    def _argument(self, call, index):
        return next((a for a in call.get("arguments", []) if a.get("index") == index), {})

    def _local_success(self, rule, calls):
        for event in rule["EVENTS"]["CHECK"]:
            for call in calls:
                if not _matches(event, call) or len(call.get("arguments", [])) != event["arity"]:
                    continue
                for callee in self.callees.get(str(call["id"]), []):
                    entries = self.entries.get((call["file"], callee), set())
                    if len(entries) != 1:
                        continue
                    entry = next(iter(entries))
                    successors = self.cfg.get(entry, [])
                    if (self.node_code.get(entry) != event["success"] or len(successors) != 1
                            or successors[0] in self.cfg):
                        continue
                    edges = self.facts.get("cfgEdges", [])
                    if not any(str(e["source"]) == entry and
                               e.get("targetCode", "").strip().rstrip(";") == "return " + event["success"] for e in edges):
                        continue
                    self._finding(rule, call, "CONSTANT-SUCCESS", "MEDIUM", "本地验证接口无条件返回成功",
                                  "调用关联到本地实现，唯一执行路径直接返回成功常量，请核对是否为测试替身",
                                  callee, "验证输入并传播验证结果", [call["code"], "return " + event["success"]],
                                  "HIGH-CPG-CONTROL")

    def _definition(self, call, argument):
        """Resolve a CPG operand or its unique reaching assignment to the RHS node."""
        direct = self.call_by_id.get(str(argument.get("id", "")))
        if direct:
            return direct
        origins = self._origins_at(call, argument.get("code", ""))
        if len(origins) == 1:
            kind, node = next(iter(origins))
            if kind == "definition":
                rhs = self._argument(self.call_by_id[node], 2)
                return self.call_by_id.get(str(rhs.get("id", "")))
        return None

    def _identity(self, call, arg):
        value = arg.get("code", "").strip().lstrip("&").strip()
        if not value:
            return None
        if re.fullmatch(r"""["'][^"']+["']|\d+""", value):
            return ("literal", value.strip("\"'"))
        if not re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", value):
            return None
        origins = self._origins_at(call, value)
        if len(origins) == 1:
            return next(iter(origins))
        return None

    def _raw_rsa(self, rule, calls):
        policy = rule["RSA_COMPONENTS"]
        for operation in calls:
            if not _matches(policy, operation):
                continue
            owners = []
            for part in policy["parts"]:
                access = self._definition(operation, self._argument(operation, part["index"]))
                if not access or not _matches(part, access):
                    break
                key = self._argument(access, part["owner"])
                if "factory" in policy:
                    factory = self._definition(access, key)
                    if not factory or not _matches({"api": policy["factory"]}, factory):
                        break
                owner = self._identity(access, key)
                if not owner:
                    break
                owners.append(owner)
            if len(owners) == 2 and owners[0] == owners[1]:
                self._finding(rule, operation, "RAW-RSA", "MEDIUM", "直接使用 RSA 分量做模幂",
                              "指数和模数来自同一把 RSA 密钥。请复核输入是否经过标准填充或签名编码",
                              operation["code"], "加密使用 RSA-OAEP，签名使用标准签名 API",
                              [operation["code"]], "HIGH-CPG-OPERANDS")

    def _key_lifecycle(self, rule, calls):
        from key_lifecycle import analyze_key_lifecycle
        analyze_key_lifecycle(self, rule, calls, _matches)

    def _jwt_inputs(self, rule):
        spec = rule["JWT_INPUTS"]
        for call in self.calls:
            if not self._rule_allowed(rule, call.get("file", "")) or not _matches(spec, call):
                continue
            args = {a["keyword"]: a for a in call.get("arguments", []) if a.get("keyword")}
            algorithms = args.get("algorithms", self._argument(call, 3))
            selection = self._definition(call, algorithms)
            if selection and selection.get("name") in ("<operator>.listLiteral", "<operator>.tupleLiteral"):
                for item in selection["arguments"]:
                    subscript = self._definition(selection, item)
                    if not subscript or subscript["name"] != "<operator>.indexAccess":
                        continue
                    if self._argument_code(subscript, 2).strip("\"'") != "alg":
                        continue
                    header = self._definition(subscript, self._argument(subscript, 1))
                    if header and _matches(spec["header"], header):
                        self._finding(rule, call, "HEADER-ALGORITHM", "HIGH", "JWT 验签算法来自未验证的令牌头",
                                      "算法白名单直接采用令牌头的 alg 字段", call["code"],
                                      "从服务端配置固定允许算法", [header["code"], call["code"]], "HIGH-CPG-OPERANDS")
                        self.unsafe_verifiers.add(str(call["id"]))
                        break
            options = args.get("options", self._argument(call, 4))
            disabled = options and self._disabled_signature(call, options)
            if not algorithms and not disabled:
                self._finding(rule, call, "ALGORITHMS-UNPROVEN", "MEDIUM", "JWT 验签算法来源待确认",
                              "未找到显式算法白名单，请确认可信 JWK 或服务端配置提供了算法限制",
                              call["code"], "使用可信算法来源", [call["code"]], "MEDIUM-UNPROVEN")
            if disabled:
                self.unsafe_verifiers.add(str(call["id"]))
                self._finding(rule, call, "SIGNATURE-DISABLED", "CRITICAL", "JWT 签名验证被关闭",
                              "解码选项 verify_signature 为 False", call["code"], "verify_signature=True",
                              [options["code"], call["code"]], "HIGH-CPG-OPERANDS")

    def _disabled_signature(self, call, options):
        # Joern lowers dict literals to a block ending in the synthetic dictionary.
        obj = options["code"].splitlines()[-1].strip()
        pending = [(n, obj) for n in self.cfg_back.get(str(call["id"]), [])]
        seen = set()
        while pending:
            node, obj = pending.pop()
            if (node, obj) in seen:
                continue
            seen.add((node, obj))
            operation = self.call_by_id.get(node, {})
            if operation.get("name") == "<operator>.assignment":
                lhs = self._argument(operation, 1)
                target = self.call_by_id.get(str(lhs.get("id")), {})
                rhs = self._argument_code(operation, 2)
                if target.get("name") == "<operator>.indexAccess" and self._argument_code(target, 1) == obj:
                    if self._argument_code(target, 2).strip("\"'") == "verify_signature":
                        if rhs == "False":
                            return True
                        continue
                if lhs.get("code") == obj:
                    obj = rhs.splitlines()[-1].strip()
                    if not obj.isidentifier():
                        continue
            elif self._argument_code(operation, 0) == obj and operation.get("name") in ("clear", "update", "pop"):
                continue
            pending.extend((n, obj) for n in self.cfg_back.get(node, []))
        return False

    def _jwt_claims(self, rule, calls):
        policy = rule["JWT_CLAIMS"]
        verified = [c for c in calls if _matches(policy["verify"], c)]
        for use in calls:
            if not _matches(policy["read"], use):
                continue
            decode = self._definition(use, self._argument(use, policy["receiver"]))
            if not decode or not _matches(policy["decode"], decode):
                continue
            proof = []
            for check in verified:
                if check.get("caller") != use.get("caller") or check.get("file") != use.get("file"):
                    continue
                if "throwsArity" in policy and len([a for a in check["arguments"] if a["index"] > 0]) != policy["throwsArity"]:
                    continue
                if policy.get("verifierFactory"):
                    factory = self._definition(check, self._argument(check, 0))
                    if not factory or not _matches(policy["verifierFactory"], factory):
                        continue
                arg = self._argument(check, policy["verifiedArgument"])
                same_object = self._definition(check, arg) == decode
                source = self._identity(decode, self._argument(decode, policy["token"]))
                same_token = policy.get("acceptToken") and source and source == self._identity(check, arg)
                if same_object or same_token:
                    proof.append((check, {}))
            if (proof and self.entries.get((use.get("file"), use.get("caller")))
                    and str(use["id"]) in self.cfg_back and not self._path_without_verification(use, proof)):
                continue
            self._finding(rule, use, "CLAIMS-BEFORE-VERIFY", "MEDIUM", "读取了仅解码的 JWT 声明",
                          "在当前方法读取声明前未证明该令牌已通过验签", use["code"],
                          "先验签，再信任声明", [decode["code"], use["code"]], "MEDIUM-CPG-CONTROL")

    def _downgrades(self, rule):
        policy = rule["DOWNGRADE"]
        for branch in self.facts.get("fallbackBranches", []):
            if not self._rule_allowed(rule, branch["file"]):
                continue
            guard = policy["failureCondition"] if branch.get("arm", "then") == "then" else policy["availableCondition"]
            if not re.fullmatch(guard, branch["condition"], re.I):
                continue
            if branch["name"] == "return":
                if not re.fullmatch(policy["unprotectedReturn"], branch["code"], re.I):
                    continue
                message = "密码能力检查失败的分支直接返回数据，请核对该返回值的保护要求"
            elif re.fullmatch(policy["weakAlternative"], branch["code"], re.I):
                message = "密码能力检查失败的分支使用弱密码模式"
            else:
                continue
            self._finding(rule, branch, "DOWNGRADE", "MEDIUM", "密码能力不可用时降低保护",
                          message, branch["code"], "失败时停止操作或使用等效保护",
                          [branch["condition"], branch["code"]], "MEDIUM-CPG-CONTROL")

    def _order_checks(self, rule: dict[str, Any], calls: list[dict[str, Any]]) -> None:
        """Evaluate CrySL-like ORDER requirements around protocol use events."""
        for check in rule.get("ORDER_CHECKS", []):
            uses = [call for call in calls if _matches({"api": check.get("useApi", r"$^")}, call)]
            required = [call for call in calls if _matches({"api": check.get("requiredApi", r"$^")}, call)]
            for use in uses:
                code = str(use.get("code", ""))
                unless = str(check.get("unlessRegex", ""))
                if unless and re.search(unless, code, re.I):
                    continue
                candidates = required
                if check.get("sameReceiver", False):
                    use_receiver = self._receiver(use, check.get("useReceiverArgument"))
                    candidates = [item for item in candidates
                                  if use_receiver and self._receiver(item, check.get("requiredReceiverArgument")) == use_receiver]
                direction = str(check.get("direction", "BEFORE")).upper()
                satisfied = any(self._precedes(item, use) for item in candidates) if direction == "BEFORE" \
                    else any(self._precedes(use, item) for item in candidates)
                if satisfied:
                    continue
                suffix = str(check.get("id", "ORDER"))
                self._finding(
                    rule, use, suffix, str(check.get("severity", "HIGH")),
                    str(check.get("title", "安全协议调用顺序不完整")),
                    str(check.get("message", "敏感操作前后缺少规则要求的安全协商或验证事件")),
                    code, str(check.get("expected", check.get("requiredApi", "required event"))),
                    [f"CPG-CALL {use.get('id')}: {code}"],
                    confidence=str(check.get("confidence", "HIGH-CPG-CONTROLFLOW")),
                )

    @staticmethod
    def _receiver(call: dict[str, Any], argument_index: Any) -> str:
        arguments = _arguments(call)
        if isinstance(argument_index, int) and 0 <= argument_index < len(arguments):
            return re.sub(r"[^A-Za-z0-9_.$>-]", "", str(arguments[argument_index].get("code", "")))
        code = str(call.get("code", ""))
        match = re.search(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\.|->)\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\(", code)
        return match.group(1) if match else ""

    def _data_flows(self, rule: dict[str, Any], calls: list[dict[str, Any]]) -> None:
        events = rule.get("EVENTS", {})
        sources = [(call, event) for event in events.get("SOURCES", []) for call in calls if _matches(event, call)]
        protectors = [(call, event) for event in events.get("PROTECTORS", []) for call in calls if _matches(event, call)]
        sinks = [(call, event) for event in events.get("SINKS", []) for call in calls if _matches(event, call)]
        sensitive_pattern = re.compile(str(rule.get("SENSITIVE", r"(?i)(password|secret|token|key|idcard|mobile)")), re.I)
        for sink, sink_event in sinks:
            sink_nodes = self._event_nodes(sink, sink_event)
            sink_text = " ".join(self.node_code.get(node, "") for node in sink_nodes) + " " + str(sink.get("code", ""))
            matching_sources: list[tuple[dict[str, Any], dict[str, Any], list[str]]] = []
            for source, source_event in sources:
                path = self._path_between(self._event_nodes(source, source_event), sink_nodes, self.ddg)
                if path:
                    matching_sources.append((source, source_event, path))
            if not matching_sources and not sensitive_pattern.search(sink_text):
                continue
            self.path_count += 1
            secure_code = str(sink_event.get("secureCodeRegex", ""))
            channel_protected = bool(secure_code and re.search(secure_code, _text(sink), re.I))
            protection_path: list[str] = []
            for protector, protector_event in protectors:
                required_predicates = set(sink_event.get("requires", []))
                ensured = protector_event.get("ensures")
                if ensured and required_predicates and ensured not in required_predicates:
                    continue
                if self._protector_reaches_sink(protector, protector_event, sink_nodes, matching_sources):
                    protection_path = [str(protector.get("id", ""))]
                    break
            if protection_path or channel_protected:
                self.protected_path_count += 1
                continue
            evidence_nodes = matching_sources[0][2] if matching_sources else list(sink_nodes)
            evidence = [self._render_node(node) for node in evidence_nodes[:12]]
            required = ", ".join(sink_event.get("requires", ["encrypted"]))
            self._finding(
                rule, sink, "UNPROTECTED", str(sink_event.get("severity", "HIGH")),
                str(sink_event.get("title", "敏感数据缺少保护")),
                str(sink_event.get("message", "敏感数据到达存储或传输出口前未证明已经加密/保护")),
                sink_text.strip(), f"路径必须先产生谓词: {required}", evidence,
                confidence="HIGH-CPG-DATAFLOW" if matching_sources else "MEDIUM-SENSITIVE-NAME",
            )

    def _connection_check(self, rule, protocol, calls):
        """Walk backwards from a connection use to its most recent configuration on each CFG path."""
        for use in calls:
            if not _matches(protocol, use):
                continue
            if protocol.get("exclude") and re.search(protocol["exclude"], use.get("code", "")):
                continue
            if any(re.fullmatch(pattern, self._argument_code(use, int(index)), re.I)
                   for index, pattern in protocol.get("excludeArguments", {}).items()):
                continue
            subject = self._argument_code(use, protocol["object"])
            pending = [(node, subject) for node in self.cfg_back.get(str(use["id"]), [])]
            seen = set()
            while pending:
                node, obj = pending.pop()
                if not obj or (node, obj) in seen:
                    continue
                seen.add((node, obj))
                call = self.call_by_id.get(node, {})
                outcome, obj = self._configuration_step(call, obj, protocol["events"])
                if outcome == "unsafe":
                    self._finding(rule, use, protocol["id"], "HIGH", protocol["title"],
                                  protocol["message"], str(call.get("code")), protocol["expected"],
                                  [str(call.get("code")), str(use.get("code"))], "HIGH-CPG-CONTROLFLOW")
                    break
                if outcome == "continue":
                    pending.extend((parent, obj) for parent in self.cfg_back.get(node, []))

    @staticmethod
    def _argument_code(call, index):
        return next((str(a.get("code", "")).strip() for a in call.get("arguments", [])
                     if a.get("index") == index), "")

    def _origins_at(self, call, subject):
        """Resolve local reference copies to allocation sites or incoming parameters."""
        key = (str(call["id"]), subject)
        if key in self.alias_origins:
            return self.alias_origins[key]
        pending = [(n, subject) for n in self.cfg_back.get(key[0], [])]
        seen, origins = set(), set()
        while pending:
            node, name = pending.pop()
            if (node, name) in seen:
                continue
            seen.add((node, name))
            previous = self.call_by_id.get(node, {})
            if previous.get("name") == "<operator>.assignment" and self._argument_code(previous, 1) == name:
                rhs = self._argument_code(previous, 2)
                if rhs in {"null", "None", "NULL", "nullptr"} or not re.fullmatch(r"[a-zA-Z_$][\w$]*", rhs):
                    origins.add(("definition", node))
                    continue
                name = rhs
            parents = self.cfg_back.get(node, [])
            if not parents:
                origins.add(("entry", name))
            pending.extend((p, name) for p in parents)
        self.alias_origins[key] = origins
        return origins

    def _configuration_step(self, call, obj, events):
        arg = lambda i: self._argument_code(call, i)
        for event in events:
            if not _matches(event, call):
                continue
            target = call.get("code", "") if event.get("result") else arg(event.get("object", 0))
            field = event.get("field", "")
            if field and not target.endswith(field):
                continue
            target_object = target[:-len(field)] if field else target
            if target_object != obj:
                if event.get("result") or not all(re.fullmatch(r"[a-zA-Z_$][\w$]*", s)
                                                  for s in (target_object, obj)):
                    continue
                origins = self._origins_at(call, obj)
                if len(origins) != 1 or self._origins_at(call, target_object) != origins:
                    continue
            value = arg(event.get("value", 1))
            if "from" in event:
                return "continue", arg(event["from"])
            if event.get("safe") and re.search(event["safe"], value):
                return "safe", obj
            if event.get("unsafe") and re.search(event["unsafe"], value):
                return "unsafe", obj
            if not event.get("skipUnknown"):
                return "unknown", obj
        if call.get("name") == "<operator>.assignment" and arg(1) == obj:
            return "continue", arg(2)
        # Java frontends represent the explicit socket cast as a separate CFG node.
        if call.get("name") == "<operator>.cast" and call.get("code") == obj:
            return "continue", arg(2)
        return "continue", obj

    def _path_without_verification(self, use, verifiers):
        entries = self.entries.get((use.get("file"), use.get("caller")), set())
        target = str(use.get("id"))
        if not entries or target not in self.cfg_back:
            return False
        blocked = {str(call["id"]) for call, _ in verifiers}
        seen = set()
        pending = [target]
        while pending:
            node = pending.pop()
            if node in seen or node in blocked:
                continue
            if node in entries:
                return True
            seen.add(node)
            pending.extend(self.cfg_back.get(node, []))
        return False

    def _verification_wrappers(self, verifiers, calls):
        """A wrapper inherits a verifier event only when that event covers every exit."""
        result = list(verifiers)
        seen = {(str(c["id"]), id(e)) for c, e in result}
        for _ in range(4):
            summaries = {}
            for call, event in result:
                key = (call.get("file"), call.get("caller"))
                exits = self.exits.get(key, set())
                if self.entries.get(key) and exits and all(not self._path_without_verification(
                        {"file": key[0], "caller": key[1], "id": exit_id}, [(call, event)])
                        for exit_id in exits):
                    summaries.setdefault(key[1], []).append(event)
            added = []
            for call in calls:
                targets = set(self.callees.get(str(call["id"]), []))
                if len(targets) != 1:
                    continue
                for event in summaries.get(next(iter(targets)), []):
                    token = (str(call["id"]), id(event))
                    if token not in seen:
                        added.append((call, event))
                        seen.add(token)
            if not added:
                break
            result.extend(added)
        return result

    def _authentication(self, rule: dict[str, Any], calls: list[dict[str, Any]]) -> None:
        events = rule.get("EVENTS", {})
        verifiers = [(call, event) for event in events.get("VERIFIERS", []) for call in calls
                     if str(call.get("id")) not in self.unsafe_verifiers and _matches(event, call)]
        successes = [(call, event) for event in events.get("SUCCESS", []) for call in calls if _matches(event, call)]
        if successes:
            verifiers = self._verification_wrappers(verifiers, calls)
        for success, success_event in successes:
            self.auth_success_count += 1
            before = []
            local = [(c, e) for c, e in verifiers if c.get("caller") == success.get("caller")
                     and c.get("file") == success.get("file")]
            node = str(success.get("id"))
            if node in self.cfg_back and self.entries.get((success.get("file"), success.get("caller"))):
                before = [(c, e) for c, e in local if self._reachable(str(c["id"]), node, self.cfg)]
                if self._path_without_verification(success, local):
                    before = []
            else:
                before = [(c, e) for c, e in verifiers if self._precedes(c, success)]
            if not before:
                late = next((c for c, _ in local if self._reachable(node, str(c["id"]), self.cfg)), None)
                if late:
                    self._finding(rule, success, "SESSION-BEFORE-VERIFY", "HIGH", "建立身份会话后才执行认证",
                                  "存在先建立身份、随后才调用凭据验证器的控制流路径",
                                  str(success.get("code")), "verify → authenticated session",
                                  [str(success.get("code")), str(late.get("code"))], "HIGH-CPG-CONTROLFLOW")
                    continue
            uncertain = [(call, event) for call, event in before if event.get("resultMustBeChecked")]
            before = [(call, event) for call, event in before if not event.get("resultMustBeChecked")]
            if uncertain and (not before or self._path_without_verification(success, before)):
                self._finding(rule, success, "RESULT-UNPROVEN", "MEDIUM",
                    "认证结果成功分支尚未证明", "验证器返回值必须控制登录成功路径；仅出现调用不足以证明认证成功",
                    str(success.get("code", "")), "检查认证返回值并在失败时拒绝建立身份",
                    [str(item.get("code", "")) for item, _ in uncertain], "MEDIUM-UNPROVEN")
                continue
            if not before:
                self._finding(
                    rule, success, "MISSING-VERIFIER", str(success_event.get("severity", "CRITICAL")),
                    str(success_event.get("title", "身份建立前缺少凭据验证")),
                    str(success_event.get("message", "创建Session或签发Token前未找到密码、证书、JWT或MFA验证")),
                    str(success.get("code", "")), "identityVerified 且认证强度满足策略",
                    [f"CPG-CALL {success.get('id')}: {success.get('code', '')}"],
                    confidence="HIGH-CPG-CONTROLFLOW",
                )
                continue
            strength = max(int(event.get("strength", 0)) for _, event in before)
            factors = {str(event.get("factor", "UNKNOWN")) for _, event in before}
            minimum = int(success_event.get("minimumStrength", rule.get("MINIMUM_STRENGTH", 2)))
            minimum_factors = int(success_event.get("minimumFactors", 1))
            if strength < minimum or len(factors - {"UNKNOWN"}) < minimum_factors:
                evidence = [f"{item.get('file')}:{item.get('line')} {item.get('code')}" for item, _ in before]
                self._finding(
                    rule, success, "WEAK-AUTH", str(success_event.get("weakSeverity", "HIGH")),
                    "身份鉴别方式强度不足",
                    f"已找到验证步骤，但强度/因素数未达到策略：strength={strength}, factors={sorted(factors)}",
                    f"strength={strength}, factors={sorted(factors)}",
                    f"minimumStrength={minimum}, minimumFactors={minimum_factors}", evidence,
                    confidence="HIGH-CPG-CONTROLFLOW",
                )

    def _event_nodes(self, call: dict[str, Any], event: dict[str, Any]) -> list[str]:
        if "argumentIndex" in event:
            return [str(a["id"]) for a in _arguments(call)
                    if int(a.get("index", -1)) == int(event["argumentIndex"]) and a.get("id")]
        argument = event.get("argument")
        args = _arguments(call)
        if isinstance(argument, int) and 0 <= argument < len(args):
            node = str(args[argument].get("id", ""))
            return [node, str(call.get("id", ""))] if node else [str(call.get("id", ""))]
        return [str(call.get("id", ""))]

    def _protector_reaches_sink(self, protector: dict[str, Any], event: dict[str, Any],
                                sink_nodes: list[str], sources: list[tuple[dict[str, Any], dict[str, Any], list[str]]]) -> bool:
        protector_nodes = self._event_nodes(protector, event)
        input_nodes = protector_nodes
        if "inputArgumentIndex" in event:
            input_nodes = self._event_nodes(protector, {"argumentIndex": event["inputArgumentIndex"]})
            protector_nodes = self._event_nodes(protector, {"argumentIndex": event["outputArgumentIndex"]})
        if not self._path_between(protector_nodes, sink_nodes, self.ddg):
            return False
        if not sources:
            return str(protector.get("caller", "")) == str(self.call_by_id.get(sink_nodes[-1], {}).get("caller", "")) \
                and int(protector.get("line", 0)) <= int(self.call_by_id.get(sink_nodes[-1], {}).get("line", 0))
        return any(self._path_between(self._event_nodes(source, source_event), input_nodes, self.ddg)
                   for source, source_event, _ in sources)

    def _precedes(self, verifier: dict[str, Any], success: dict[str, Any]) -> bool:
        if str(verifier.get("caller", "")) == str(success.get("caller", "")):
            if int(verifier.get("line", 0)) >= int(success.get("line", 0)):
                return False
            if self._reachable(str(verifier.get("id", "")), str(success.get("id", "")), self.cfg):
                return True
            return True
        # A verifier in a helper called before the success event also satisfies
        # the predicate.  This follows Joern call edges up to four levels.
        success_caller = str(success.get("caller", ""))
        verifier_caller = str(verifier.get("caller", ""))
        for earlier in self.calls_by_method.get(success_caller, []):
            if int(earlier.get("line", 0)) >= int(success.get("line", 0)):
                continue
            if self._method_reaches(self.callees.get(str(earlier.get("id", "")), []), verifier_caller, 4):
                return True
        return False

    def _method_reaches(self, methods: list[str], target: str, depth: int) -> bool:
        roots = tuple(sorted({method for method in methods if method}))
        cache_key = (roots, target, depth)
        cached = self.method_reach_cache.get(cache_key)
        if cached is not None:
            return cached
        queue = deque((method, 0) for method in roots)
        visited: set[str] = set()
        while queue:
            method, distance = queue.popleft()
            if method in visited:
                continue
            visited.add(method)
            if method == target:
                self.method_reach_cache[cache_key] = True
                return True
            if distance >= depth:
                continue
            for callee in self.method_callees.get(method, set()):
                if callee not in visited:
                    queue.append((callee, distance + 1))
        self.method_reach_cache[cache_key] = False
        return False

    def _path_between(self, starts: list[str], targets: list[str], graph: dict[str, list[str]]) -> list[str]:
        target_set = {item for item in targets if item}
        queue = deque((item, [item]) for item in starts if item)
        seen: set[str] = set()
        while queue and len(seen) < 3000:
            node, path = queue.popleft()
            if node in seen:
                continue
            seen.add(node)
            if node in target_set and len(path) > 1:
                return path
            for child in graph.get(node, []):
                if child not in seen:
                    queue.append((child, [*path, child]))
        return []

    def _reachable(self, source: str, target: str, graph: dict[str, list[str]]) -> bool:
        return bool(self._path_between([source], [target], graph))

    def _render_node(self, node: str) -> str:
        return f"CPG node={node}: {self.node_code.get(node, '')}".strip()

    def _finding(self, rule: dict[str, Any], call: dict[str, Any], suffix: str,
                 severity: str, title: str, message: str, actual: str,
                 expected: str, data_flow: list[str], confidence: str) -> None:
        category = str(rule.get("CATEGORY", "SECURITY_FLOW"))
        recommendation = str(rule.get("RECOMMENDATION", "根据规则补充加密、完整性保护或身份验证。"))
        self.findings.append({
            "ruleId": f"{rule['ID']}-{suffix}", "title": title, "severity": severity,
            "category": category, "algorithm": str(rule.get("SPEC", category)),
            "file": str(call.get("file", "")), "line": int(call.get("line", 0)),
            "column": int(call.get("column", 0)), "api": str(call.get("name", "")),
            "message": message, "actual": actual, "expected": expected,
            "evidence": str(call.get("code", "")), "recommendation": recommendation,
            "confidence": confidence, "dataFlow": data_flow,
            "standardBasis": rule.get("STANDARD", "项目安全基线"),
        })


def analyze_security_flows(facts: dict[str, Any], rules: list[dict[str, Any]],
                           file_rule_ids: dict[str, list[str]] | None = None) -> dict[str, Any]:
    return SecurityFlowEngine(facts, rules, file_rule_ids).analyze()

