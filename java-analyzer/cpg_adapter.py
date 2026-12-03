#!/usr/bin/env python3
"""Java Joern frontend using the shared language-neutral CPG fact query."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


def _runtime():
    path = Path(__file__).resolve().parent.parent / "c-cpp-analyzer" / "cpg_adapter.py"
    spec = importlib.util.spec_from_file_location("crypto_joern_runtime", path)
    if spec is None or spec.loader is None:
        raise OSError(f"无法加载Joern运行适配器: {path}")
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves annotations through sys.modules while executing the
    # shared adapter, so register the dynamic module before exec_module().
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def build_cpg_facts(project: Path, work_dir: Path, joern_home: str | None = None,
                    timeout: int = 600) -> dict[str, Any]:
    runtime = _runtime()
    project, work_dir = project.resolve(), work_dir.resolve()
    commands = runtime.discover_joern(joern_home)
    if not commands:
        return {"status": "FAILED", "message": "未找到Joern", "facts": {}, "artifacts": {}, "stats": {}}
    work_dir.mkdir(parents=True, exist_ok=True)
    cpg = work_dir / "cpg.bin"
    facts = work_dir / "java-security-flow-facts.json"
    parse_log = work_dir / "joern-parse.log"
    query_log = work_dir / "joern-java-security-query.log"
    query = Path(__file__).resolve().parent.parent / "c-cpp-analyzer" / "queries" / "cpp_protocol_facts.sc"
    artifacts = {"cpg": cpg, "facts": facts, "parseLog": parse_log, "queryLog": query_log}
    try:
        frontend = commands.parse.parent / ("javasrc2cpg.bat" if os.name == "nt" else "javasrc2cpg")
        if frontend.is_file():
            parse_heap = os.getenv("CRYPTO_JOERN_JAVA_PARSE_XMX", "2048m").strip()
            if not parse_heap or any(character not in "0123456789mMgG" for character in parse_heap):
                parse_heap = "2048m"
            parse_command = [str(frontend), f"-J-Xmx{parse_heap}", "--delombok-mode", "no-delombok",
                             str(project), "--output", str(cpg)]
        else:
            parse_command = [str(commands.parse), str(project), "--language", "JAVASRC", "--output", str(cpg),
                             "--nooverlays", "--frontend-args", "--delombok-mode", "no-delombok"]
        parse_code, parse_seconds = runtime._run(parse_command, commands.parse.parent, parse_log, timeout)
        if parse_code != 0 or not cpg.is_file():
            return runtime._failure(f"joern-parse失败，退出码{parse_code}", artifacts,
                                    {"parseSeconds": parse_seconds})
        query_command = runtime._query_command(commands.shell, query, cpg, facts)
        query_command.extend(["--param", "profile=flow"])
        query_code, query_seconds = runtime._run(query_command, work_dir, query_log, timeout)
        if query_code != 0 or not facts.is_file():
            return runtime._failure(f"Joern Java安全流查询失败，退出码{query_code}", artifacts,
                                    {"parseSeconds": parse_seconds, "querySeconds": query_seconds})
        document = json.loads(facts.read_text(encoding="utf-8"))
        if isinstance(document, list):
            document = {key: value for item in document if isinstance(item, dict) for key, value in item.items()}
        method_count = int(document.get("methodCount", len(document.get("methods", []))) or 0)
        if method_count <= 0:
            return runtime._failure("Joern Java生成了空CPG（方法数为0）", artifacts,
                                    {"parseSeconds": parse_seconds, "querySeconds": query_seconds})
        dataflow_status = str(document.get("dataflowStatus", "SUCCESS"))
        return {
            "status": "SUCCESS",
            "message": "Joern Java CPG和安全流事实导出完成" if dataflow_status == "SUCCESS"
                       else "Joern Java AST/CFG/调用图已完成，DDG对异常节点采用降级导出",
            "facts": document,
            "artifacts": {name: str(path.resolve()) for name, path in artifacts.items() if path.exists()},
            "stats": {
                "parseSeconds": parse_seconds, "querySeconds": query_seconds,
                "methodCount": method_count, "callCount": len(document.get("calls", [])),
                "callEdgeCount": len(document.get("callEdges", [])), "cfgEdgeCount": len(document.get("cfgEdges", [])),
                "ddgEdgeCount": len(document.get("ddgEdges", [])),
                "dataflowStatus": dataflow_status,
                "dataflowMessage": document.get("dataflowMessage", ""),
                "graphKinds": ["AST", "CFG", "CALL_GRAPH",
                               "DDG_REACHING_DEF" if dataflow_status == "SUCCESS" else "DDG_PARTIAL"],
            },
        }
    except subprocess.TimeoutExpired:
        return runtime._failure(f"Joern执行超过{timeout}秒", artifacts, {})
    except (OSError, json.JSONDecodeError) as exc:
        return runtime._failure(f"Joern Java结果处理失败：{exc}", artifacts, {})

