#!/usr/bin/env python3
"""Command-line entry point for C/C++ cryptographic API misuse analysis."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import os
import time
from pathlib import Path

SHARED_FLOW = Path(__file__).resolve().parent.parent / "security-flow"
if str(SHARED_FLOW) not in sys.path:
    sys.path.insert(0, str(SHARED_FLOW))

from cpg_adapter import build_cpg_facts
from dsl import DslError, load_rules
from flow_engine import analyze_security_flows
from governance import enrich, catalog_path, authorization_sources
from rule_loader import FlowRuleError, load_flow_rules
from semantic_engine import analyze_protocols
from source_filter import filter_sources


CPP_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}


def _elapsed(started: float) -> float:
    return round(time.perf_counter() - started, 3)


def _source_files(project: Path) -> list[Path]:
    if project.is_file():
        return [project] if project.suffix.lower() in CPP_EXTENSIONS else []
    return [path for path in project.rglob("*") if path.is_file() and path.suffix.lower() in CPP_EXTENSIONS
            and not any(part in {".git", "build", "dist", "node_modules", "joern", ".crypto-sast-reports", ".crypto-sast-work"} for part in path.parts)]


def _write(payload: dict, output: Path | None) -> int:
    if "--project" in sys.argv:
        enrich(payload, sys.argv[sys.argv.index("--project") + 1], "cpp")
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


def _stage_eligible(project: Path, eligible: list[Path], work: Path) -> Path:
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


def _relative_file_rules(project: Path, file_rules: dict[str, list[str]]) -> dict[str, list[str]]:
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


def main() -> int:
    total_started = time.perf_counter()
    timings: dict[str, float] = {}
    parser = argparse.ArgumentParser(description="Analyze C/C++ cryptographic API misuse with Joern CPG")
    parser.add_argument("--project", required=True)
    parser.add_argument("--output")
    parser.add_argument("--joern-home")
    parser.add_argument("--cpg-work-dir")
    parser.add_argument("--cpg-timeout", type=int, default=600)
    parser.add_argument("--cpg-mode", choices=("required", "off"), default="required")
    parser.add_argument("--rule-dir")
    args = parser.parse_args()

    project = Path(args.project).resolve()
    output = Path(args.output).resolve() if args.output else None
    if not project.exists():
        payload = {"status": "FAILED", "message": f"项目不存在: {project}", "findings": []}
        print(json.dumps(payload, ensure_ascii=False))
        return 2
    phase_started = time.perf_counter()
    sources = _source_files(project)
    timings["sourceDiscoverySeconds"] = _elapsed(phase_started)
    if not sources:
        payload = {"status": "SKIPPED", "message": "未发现C/C++源文件", "findings": [], "findingCount": 0}
        return _write(payload, output)
    phase_started = time.perf_counter()
    try:
        rules = load_rules(Path(args.rule_dir).resolve() if args.rule_dir else None)
        flow_rules = load_flow_rules([
            Path(__file__).resolve().parent / "rules" / "data_protection",
            Path(__file__).resolve().parent / "rules" / "authentication",
        ])
    except (DslError, FlowRuleError) as exc:
        payload = {"status": "FAILED", "message": f"C/C++ DSL规则加载失败: {exc}", "findings": []}
        _write(payload, output)
        return 3
    timings["ruleLoadingSeconds"] = _elapsed(phase_started)
    work = Path(args.cpg_work_dir).resolve() if args.cpg_work_dir else (
        output.parent / "joern-cpp-cpg" if output else Path.cwd() / ".joern-cpp-cpg"
    )
    phase_started = time.perf_counter()
    filtered = filter_sources(project, sources, rules)
    flow_filtered = filter_sources(project, sources, flow_rules)
    eligible = list(dict.fromkeys([*filtered["eligible"], *flow_filtered["eligible"]]))
    matched_libraries = filtered["matchedLibraries"]
    active_rules = filtered["activeRules"]
    active_flow_rules = flow_filtered["activeRules"]
    timings["includeFilteringSeconds"] = _elapsed(phase_started)
    if catalog_path(project).is_file():
        os.environ["CRYPTO_SENSITIVE_CATALOG"] = str(catalog_path(project).resolve())
        eligible = sources
    else:
        eligible = list(dict.fromkeys([*eligible, *authorization_sources(sources)]))
    if not eligible:
        timings["totalSeconds"] = _elapsed(total_started)
        return _write({
            "status": "SKIPPED", "message": "发现C/C++源码，但没有文件include当前.ccrysl规则覆盖的密码库",
            "analysisMode": "IMPORT_FILTER_SKIPPED", "filesDiscovered": len(sources), "filesScanned": 0,
            "filesSkippedByLibraryFilter": len(sources), "matchedLibraries": [], "libraryFilteredFiles": {},
            "fileRuleMatches": {}, "filterMode": "CRYSL_AND_SECURITY_FLOW_SPEC_IMPORT", "findingCount": 0, "semanticRuleCount": 0,
            "cpgStatus": "SKIPPED", "cpgMessage": "未命中规则库，未启动Joern",
            "cpgStats": {}, "cpgArtifacts": {}, "protocolStats": {}, "ruleStats": {},
            "algorithmStats": {}, "findings": [], "parseErrors": [], "timings": timings,
        }, output)
    phase_started = time.perf_counter()
    analysis_project = _stage_eligible(project, eligible, work)
    staged_file_rules = _relative_file_rules(project, filtered["fileRules"])
    staged_flow_file_rules = _relative_file_rules(project, flow_filtered["fileRules"])
    timings["sourceStagingSeconds"] = _elapsed(phase_started)
    cpg = {"status": "SKIPPED", "message": "CPG已关闭", "facts": {}, "stats": {}, "artifacts": {}}
    protocol = {"findings": [], "stats": {"dslRuleCount": len(active_rules)}}
    security_flow = {"findings": [], "stats": {"securityFlowRuleCount": len(active_flow_rules)}}
    if args.cpg_mode != "off":
        phase_started = time.perf_counter()
        cpg = build_cpg_facts(analysis_project, work, args.joern_home, args.cpg_timeout)
        timings["joernTotalSeconds"] = _elapsed(phase_started)
        if cpg.get("status") == "SUCCESS":
            phase_started = time.perf_counter()
            protocol = analyze_protocols(analysis_project, cpg.get("facts", {}),
                                         Path(args.rule_dir).resolve() if args.rule_dir else None,
                                         active_rules, staged_file_rules)
            timings["protocolAnalysisSeconds"] = _elapsed(phase_started)
            phase_started = time.perf_counter()
            security_flow = analyze_security_flows(cpg.get("facts", {}), active_flow_rules,
                                                   staged_flow_file_rules)
            timings["securityFlowAnalysisSeconds"] = _elapsed(phase_started)
    findings = [*protocol.get("findings", []), *security_flow.get("findings", [])]
    by_rule: dict[str, int] = {}
    by_algorithm: dict[str, int] = {}
    for finding in findings:
        by_rule[finding["ruleId"]] = by_rule.get(finding["ruleId"], 0) + 1
        by_algorithm[finding["algorithm"]] = by_algorithm.get(finding["algorithm"], 0) + 1
    status = "SUCCESS" if cpg.get("status") == "SUCCESS" else "FAILED"
    timings["joernParseSeconds"] = float(cpg.get("stats", {}).get("parseSeconds", 0) or 0)
    timings["joernQuerySeconds"] = float(cpg.get("stats", {}).get("querySeconds", 0) or 0)
    timings["totalSeconds"] = _elapsed(total_started)
    payload = {
        "schemaVersion": "1.1", "engine": "cpp-crypto-analyzer",
        "status": status,
        "message": "Joern已生成C/C++ AST、CFG、调用图和DDG，DSL协议分析完成" if status == "SUCCESS"
                   else "Joern CPG是必需阶段，检测未完成: " + str(cpg.get("message", "")),
        "analysisMode": "JOERN_C2CPG(AST+CFG+CALL_GRAPH+DDG)+CPP_CRYSL_DSL" if status == "SUCCESS"
                        else "JOERN_C2CPG_REQUIRED_FAILED",
        "filesDiscovered": len(sources), "filesScanned": len(eligible),
        "filesSkippedByLibraryFilter": len(sources) - len(eligible),
        "matchedLibraries": matched_libraries,
        "libraryFilteredFiles": filtered["fileLibraries"],
        "fileRuleMatches": {
            path: sorted(set(filtered["fileRules"].get(path, [])) | set(flow_filtered["fileRules"].get(path, [])))
            for path in set(filtered["fileRules"]) | set(flow_filtered["fileRules"])
        },
        "filterMode": "CRYSL_AND_SECURITY_FLOW_SPEC_IMPORT",
        "findingCount": len(findings),
        "semanticRuleCount": len(active_rules) + len(active_flow_rules),
        "cpgStatus": cpg.get("status"), "cpgMessage": cpg.get("message"),
        "cpgStats": cpg.get("stats", {}), "cpgArtifacts": cpg.get("artifacts", {}),
        "protocolStats": {**protocol.get("stats", {}), "securityFlow": security_flow.get("stats", {})},
        "ruleStats": by_rule, "algorithmStats": by_algorithm, "findings": findings,
        "parseErrors": [], "timings": timings,
    }
    return _write(payload, output)


if __name__ == "__main__":
    sys.exit(main())
