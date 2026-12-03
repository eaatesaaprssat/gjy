#!/usr/bin/env python3
"""Runs Joern 4.x c2cpg and exports C/C++ protocol facts."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class JoernCommands:
    parse: Path
    shell: Path


def _launcher(home: Path, name: str) -> Path | None:
    for path in (home / f"{name}.bat", home / name, home / "bin" / f"{name}.bat", home / "bin" / name):
        if path.is_file():
            return path
    return None


def discover_joern(home: str | None = None) -> JoernCommands | None:
    roots: list[Path] = []
    for raw in (home, os.getenv("CRYPTO_JOERN_HOME"), os.getenv("JOERN_HOME")):
        if raw:
            roots.append(Path(raw).expanduser().resolve())
    base = Path(__file__).resolve().parent
    roots.extend((
        base / "joern" / "joern-cli",
        base.parent / "python-analyzer" / "joern" / "joern-cli",
        base.parent / "joern-runtime" / "joern-cli",
        base.parent.parent / "joern" / "joern-cli",
    ))
    for root in roots:
        parser, shell = _launcher(root, "joern-parse"), _launcher(root, "joern")
        if parser and shell:
            return JoernCommands(parser, shell)
    parser = shutil.which("joern-parse.bat") or shutil.which("joern-parse")
    shell = shutil.which("joern.bat") or shutil.which("joern")
    return JoernCommands(Path(parser), Path(shell)) if parser and shell else None


def _run(command: list[str], cwd: Path, log_file: Path, timeout: int) -> tuple[int, float]:
    started = time.monotonic()
    child_env = os.environ.copy()
    # Tomcat/IDEA commonly puts its own JMX port in JAVA_OPTS.  Joern's Windows
    # launcher consumes JAVA_OPTS as JVM arguments, so inheriting Tomcat's
    # -Dcom.sun.management.jmxremote.port causes the child JVM to bind the same
    # port and fail before CPG construction starts.
    for name in (
        "JAVA_OPTS", "CATALINA_OPTS", "JPDA_OPTS", "JDK_JAVA_OPTIONS",
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JOERN_CLI_OPTS",
    ):
        child_env.pop(name, None)
    joern_java_home = os.getenv("CRYPTO_JOERN_JAVA_HOME")
    if joern_java_home:
        child_env["JAVA_HOME"] = joern_java_home
    if any("ReplBridge" in argument for argument in command):
        query_heap = os.getenv("CRYPTO_JOERN_QUERY_XMX", "1536m").strip()
        if not query_heap or any(character not in "0123456789mMgG" for character in query_heap):
            query_heap = "1536m"
        # ReplBridge launches a second script JVM. Command-line flags only cap the bridge;
        # JAVA_TOOL_OPTIONS also caps that child and prevents Windows page-file exhaustion.
        child_env["JAVA_TOOL_OPTIONS"] = (
            f"-Xmx{query_heap} -Xss512k -XX:+UseSerialGC -XX:ReservedCodeCacheSize=64m"
        )
    with log_file.open("w", encoding="utf-8") as stream:
        completed = subprocess.run(
            command, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT,
            text=True, check=False, timeout=timeout, env=child_env,
        )
    return completed.returncode, round(time.monotonic() - started, 3)


def _query_command(shell: Path, query: Path, cpg: Path, facts: Path) -> list[str]:
    """Avoid the Windows .bat '=' parsing bug by invoking ReplBridge directly."""
    if os.name != "nt" or shell.suffix.lower() != ".bat":
        return [
            str(shell), "--nocolors", "--script", str(query),
            "--param", f"cpgFile={cpg.as_posix()}", "--param", f"outFile={facts.as_posix()}",
        ]
    home = shell.parent
    java_candidates: list[Path] = []
    for variable in ("CRYPTO_JOERN_JAVA_HOME", "JAVA_HOME"):
        if os.getenv(variable):
            java_candidates.append(Path(os.environ[variable]) / "bin" / "java.exe")
    java_candidates.append(Path(r"D:\jdk\bin\java.exe"))
    path_java = shutil.which("java")
    if path_java:
        java_candidates.append(Path(path_java))
    java = next((candidate for candidate in java_candidates if candidate.is_file()), None)
    if java is None:
        raise OSError("Joern查询需要JDK 21；请设置CRYPTO_JOERN_JAVA_HOME")
    query_heap = os.getenv("CRYPTO_JOERN_QUERY_XMX", "1536m").strip()
    if not query_heap or any(character not in "0123456789mMgG" for character in query_heap):
        query_heap = "1536m"
    return [
        str(java), f"-Dlog4j.configurationFile={home / 'conf' / 'log4j2.xml'}",
        f"-Xmx{query_heap}", "-Xss512k", "-XX:+UseSerialGC", "-XX:ReservedCodeCacheSize=64m",
        "-cp", str(home / "lib" / "*"), "io.joern.joerncli.console.ReplBridge",
        "--nocolors", "--script", str(query),
        "--param", f"cpgFile={cpg.as_posix()}", "--param", f"outFile={facts.as_posix()}",
    ]


def build_cpg_facts(
    project: Path,
    work_dir: Path,
    joern_home: str | None = None,
    timeout: int = 600,
) -> dict[str, Any]:
    project = project.resolve()
    work_dir = work_dir.resolve()
    commands = discover_joern(joern_home)
    if not commands:
        return {"status": "FAILED", "message": "未找到Joern", "facts": {}, "artifacts": {}, "stats": {}}
    work_dir.mkdir(parents=True, exist_ok=True)
    cpg = work_dir / "cpg.bin"
    facts = work_dir / "cpp-protocol-facts.json"
    parse_log = work_dir / "joern-parse.log"
    query_log = work_dir / "joern-cpp-protocol-query.log"
    query = Path(__file__).resolve().parent / "queries" / "cpp_protocol_facts.sc"
    artifacts = {"cpg": cpg, "facts": facts, "parseLog": parse_log, "queryLog": query_log}
    try:
        parse_command = [str(commands.parse), str(project.resolve()), "--language", "C", "--output", str(cpg)]
        parse_code, parse_seconds = _run(parse_command, commands.parse.parent, parse_log, timeout)
        if parse_code != 0 or not cpg.is_file():
            return _failure(f"joern-parse失败，退出码{parse_code}", artifacts, {"parseSeconds": parse_seconds})
        query_command = _query_command(commands.shell, query, cpg, facts)
        query_code, query_seconds = _run(query_command, work_dir, query_log, timeout)
        if query_code != 0 or not facts.is_file():
            return _failure(
                f"Joern协议查询失败，退出码{query_code}", artifacts,
                {"parseSeconds": parse_seconds, "querySeconds": query_seconds},
            )
        document = json.loads(facts.read_text(encoding="utf-8"))
        if isinstance(document, list):
            document = {key: value for item in document if isinstance(item, dict) for key, value in item.items()}
        dataflow_status = str(document.get("dataflowStatus", "SUCCESS")).upper()
        dataflow_message = str(document.get("dataflowMessage", ""))
        graph_kinds = ["AST", "CFG", "CALL_GRAPH"]
        graph_kinds.append("DDG_REACHING_DEF" if dataflow_status == "SUCCESS" else "DDG_PARTIAL")
        return {
            "status": "SUCCESS",
            "message": (
                "Joern c2cpg构建和C/C++协议事实导出完成"
                if dataflow_status == "SUCCESS"
                else "Joern C/C++ AST/CFG/调用图已完成，DDG对大型或异常图采用降级导出"
            ),
            "facts": document,
            "artifacts": {name: str(path.resolve()) for name, path in artifacts.items() if path.exists()},
            "stats": {
                "parseSeconds": parse_seconds,
                "querySeconds": query_seconds,
                "schemaVersion": document.get("schemaVersion", "unknown"),
                "methodCount": len(document.get("methods", [])),
                "parameterCount": len(document.get("parameters", [])),
                "callCount": len(document.get("calls", [])),
                "callEdgeCount": len(document.get("callEdges", [])),
                "astEdgeCount": len(document.get("astEdges", [])),
                "cfgEdgeCount": len(document.get("cfgEdges", [])),
                "ddgEdgeCount": len(document.get("ddgEdges", [])),
                "literalCount": len(document.get("literals", [])),
                "identifierCount": len(document.get("identifiers", [])),
                "dataflowStatus": dataflow_status,
                "dataflowMessage": dataflow_message,
                "graphKinds": graph_kinds,
            },
        }
    except subprocess.TimeoutExpired:
        return _failure(f"Joern执行超过{timeout}秒", artifacts, {})
    except (OSError, json.JSONDecodeError) as exc:
        return _failure(f"Joern结果处理失败：{exc}", artifacts, {})


def _failure(message: str, artifacts: dict[str, Path], stats: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": "FAILED", "message": message, "facts": {}, "stats": stats,
        "artifacts": {name: str(path.resolve()) for name, path in artifacts.items() if path.exists()},
    }
