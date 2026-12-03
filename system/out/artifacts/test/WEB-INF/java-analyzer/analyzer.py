#!/usr/bin/env python3
"""Java data-protection and authentication analysis over Joern CPG."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import os
import time
import traceback
from pathlib import Path

SHARED_FLOW = Path(__file__).resolve().parent.parent / "security-flow"
if str(SHARED_FLOW) not in sys.path:
    sys.path.insert(0, str(SHARED_FLOW))

from cpg_adapter import build_cpg_facts
from flow_engine import analyze_security_flows
from governance import enrich, catalog_path, authorization_sources
from rule_loader import FlowRuleError, load_flow_rules, matching_rule_ids


IMPORT_RE = re.compile(r"(?m)^\s*import\s+(?:static\s+)?([A-Za-z_$][A-Za-z0-9_.$]*(?:\.\*)?)\s*;")


def _elapsed(started: float) -> float:
    return round(time.perf_counter() - started, 3)


def _sources(project: Path) -> list[Path]:
    files = [project] if project.is_file() else list(project.rglob("*.java"))
    excluded = {".git", "target", "build", "out", "node_modules", ".crypto-sast-reports", ".crypto-sast-work"}
    return [path for path in files
            if path.is_file() and not any(part.lower() in excluded for part in path.parts)]


def _read(path: Path) -> str:
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return path.read_text(encoding=encoding)
        except (OSError, UnicodeDecodeError):
            continue
    return ""


def _file_rules(sources: list[Path], rules: list[dict]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for path in sources:
        rule_ids = sorted(matching_rule_ids(["java.lang.*", *IMPORT_RE.findall(_read(path))], rules))
        if rule_ids:
            result[str(path)] = rule_ids
    return result


def _relative_rules(project: Path, file_rules: dict[str, list[str]]) -> dict[str, list[str]]:
    root = project if project.is_dir() else project.parent
    result = {}
    for raw, ids in file_rules.items():
        path = Path(raw)
        try:
            key = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            key = path.name
        result[key] = ids
    return result


def _stage(project: Path, sources: list[Path], work: Path) -> tuple[Path, dict[str, str], list[str]]:
    """Copy sources to short paths so Tomcat's long temp root cannot exceed MAX_PATH."""
    root = project if project.is_dir() else project.parent
    staged = work / "eligible-source"
    if staged.exists():
        shutil.rmtree(staged)
    staged.mkdir(parents=True, exist_ok=True)
    staged_to_original: dict[str, str] = {}
    failures: list[str] = []
    for source in sources:
        try:
            relative = source.resolve().relative_to(root.resolve())
        except ValueError:
            relative = Path(source.name)
        original = relative.as_posix()
        bucket = hashlib.sha256(original.encode("utf-8", errors="replace")).hexdigest()[:12]
        safe_name = re.sub(r"[^A-Za-z0-9_$.-]", "_", source.name) or "Source.java"
        if not safe_name.lower().endswith(".java"):
            safe_name += ".java"
        target = staged / bucket / safe_name
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            staged_to_original[f"{bucket}/{safe_name}".lower()] = original
        except OSError as exc:
            failures.append(f"{original}: {exc}")
    return staged, staged_to_original, failures


def _restore_source_paths(facts: dict, staged_to_original: dict[str, str]) -> None:
    """Replace flattened staging paths in exported facts with original project paths."""
    basename_map: dict[str, str | None] = {}
    for staged_key, original in staged_to_original.items():
        basename = staged_key.rsplit("/", 1)[-1]
        basename_map[basename] = original if basename not in basename_map else None

    def restore(value: str) -> str:
        normalized = value.replace("\\", "/").lower()
        parts = [part for part in normalized.split("/") if part]
        if len(parts) >= 2:
            matched = staged_to_original.get("/".join(parts[-2:]))
            if matched:
                return matched
        if parts:
            matched = basename_map.get(parts[-1])
            if matched:
                return matched
        return value

    for collection in ("methods", "parameters", "keyReturns", "literals", "identifiers", "calls", "ddgEdges", "cfgEdges", "fallbackBranches"):
        for item in facts.get(collection, []):
            if not isinstance(item, dict):
                continue
            for field in ("file", "filename"):
                if isinstance(item.get(field), str):
                    item[field] = restore(item[field])


def _write(payload: dict, output: Path | None, facts=None) -> int:
    if "--project" in sys.argv:
        enrich(payload, sys.argv[sys.argv.index("--project") + 1], "java", facts)
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


def main() -> int:
    total_started = time.perf_counter()
    timings: dict[str, float] = {}
    parser = argparse.ArgumentParser(description="Java Joern data-protection/authentication analyzer")
    parser.add_argument("--project", required=True)
    parser.add_argument("--output")
    parser.add_argument("--joern-home")
    parser.add_argument("--cpg-work-dir")
    parser.add_argument("--cpg-timeout", type=int, default=600)
    args = parser.parse_args()
    project = Path(args.project).resolve()
    output = Path(args.output).resolve() if args.output else None
    phase_started = time.perf_counter()
    sources = _sources(project) if project.exists() else []
    timings["sourceDiscoverySeconds"] = _elapsed(phase_started)
    if not sources:
        return _write({"status": "SKIPPED", "message": "未发现Java源文件", "findings": [], "findingCount": 0}, output)
    phase_started = time.perf_counter()
    try:
        rules = load_flow_rules([
            Path(__file__).resolve().parent / "rules" / "data_protection",
            Path(__file__).resolve().parent / "rules" / "authentication",
        ])
    except FlowRuleError as exc:
        return _write({"status": "FAILED", "message": f"Java安全流规则加载失败: {exc}", "findings": []}, output)
    timings["ruleLoadingSeconds"] = _elapsed(phase_started)
    phase_started = time.perf_counter()
    file_rules = _file_rules(sources, rules)
    eligible = [path for path in sources if str(path) in file_rules]
    active_ids = {item for values in file_rules.values() for item in values}
    active_rules = [rule for rule in rules if str(rule["ID"]) in active_ids]
    timings["importFilteringSeconds"] = _elapsed(phase_started)
    if catalog_path(project).is_file():
        os.environ["CRYPTO_SENSITIVE_CATALOG"] = str(catalog_path(project).resolve())
        eligible = sources
    else:
        eligible = list(dict.fromkeys([*eligible, *authorization_sources(sources)]))
    if not eligible:
        timings["totalSeconds"] = _elapsed(total_started)
        return _write({
            "status": "SKIPPED", "message": "Java导入段未命中数据保护或身份鉴别SPEC，未启动Joern",
            "analysisMode": "SECURITY_FLOW_SPEC_IMPORT_SKIPPED", "filesDiscovered": len(sources),
            "filesScanned": 0, "filesSkippedByLibraryFilter": len(sources), "filterMode": "SECURITY_FLOW_SPEC_IMPORT",
            "fileRuleMatches": {}, "semanticRuleCount": 0, "findingCount": 0, "findings": [],
            "cpgStatus": "SKIPPED", "cpgStats": {}, "cpgArtifacts": {}, "protocolStats": {},
            "timings": timings,
        }, output)
    work = Path(args.cpg_work_dir).resolve() if args.cpg_work_dir else (
        output.parent / "joern-java-cpg" if output else Path.cwd() / ".joern-java-cpg"
    )
    phase_started = time.perf_counter()
    staged, staged_to_original, staging_failures = _stage(project, eligible, work)
    timings["sourceStagingSeconds"] = _elapsed(phase_started)
    staged_count = len(staged_to_original)
    if staged_count == 0:
        timings["totalSeconds"] = _elapsed(total_started)
        detail = "；".join(staging_failures[:10])
        return _write({
            "status": "FAILED", "message": "命中规则的Java源码均无法暂存" + (f"：{detail}" if detail else ""),
            "analysisMode": "SOURCE_STAGING_FAILED", "filesDiscovered": len(sources),
            "filesScanned": 0, "filesSkippedByLibraryFilter": len(sources),
            "fileRuleMatches": _relative_rules(project, file_rules), "semanticRuleCount": len(active_rules),
            "findingCount": 0, "findings": [], "parseErrors": staging_failures,
            "cpgStatus": "FAILED", "cpgStats": {}, "cpgArtifacts": {}, "protocolStats": {},
            "timings": timings,
        }, output)
    phase_started = time.perf_counter()
    cpg = build_cpg_facts(staged, work, args.joern_home, args.cpg_timeout)
    timings["joernTotalSeconds"] = _elapsed(phase_started)
    flow = {"findings": [], "stats": {"securityFlowRuleCount": len(active_rules)}}
    if cpg.get("status") == "SUCCESS":
        _restore_source_paths(cpg.get("facts", {}), staged_to_original)
        phase_started = time.perf_counter()
        flow = analyze_security_flows(cpg.get("facts", {}), active_rules, _relative_rules(project, file_rules))
        timings["securityFlowAnalysisSeconds"] = _elapsed(phase_started)
    findings = flow.get("findings", [])
    by_rule, by_category = {}, {}
    for finding in findings:
        by_rule[finding["ruleId"]] = by_rule.get(finding["ruleId"], 0) + 1
        by_category[finding["category"]] = by_category.get(finding["category"], 0) + 1
    success = cpg.get("status") == "SUCCESS"
    timings["joernParseSeconds"] = float(cpg.get("stats", {}).get("parseSeconds", 0) or 0)
    timings["joernQuerySeconds"] = float(cpg.get("stats", {}).get("querySeconds", 0) or 0)
    timings["totalSeconds"] = _elapsed(total_started)
    return _write({
        "schemaVersion": "1.1", "engine": "java-security-flow-analyzer",
        "status": "SUCCESS" if success else "FAILED",
        "message": "Java Joern数据保护与身份鉴别分析完成" if success else "Java Joern分析失败: " + str(cpg.get("message", "")),
        "analysisMode": "JOERN_JAVASRC_CPG+CRYSL_SECURITY_FLOW" if success else "JOERN_REQUIRED_FAILED",
        "project": str(project), "filesDiscovered": len(sources), "filesScanned": staged_count,
        "filesSkippedByLibraryFilter": len(sources) - staged_count, "filterMode": "SECURITY_FLOW_SPEC_IMPORT",
        "fileRuleMatches": file_rules, "semanticRuleCount": len(active_rules),
        "cpgStatus": cpg.get("status"), "cpgMessage": cpg.get("message"),
        "cpgStats": cpg.get("stats", {}), "cpgArtifacts": cpg.get("artifacts", {}),
        "protocolStats": flow.get("stats", {}), "findingCount": len(findings),
        "ruleStats": by_rule, "algorithmStats": by_category, "findings": findings,
        "parseErrors": staging_failures,
        "timings": timings,
    }, output, cpg.get("facts", {}))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as exc:
        traceback.print_exc()
        output_path = None
        try:
            if "--output" in sys.argv:
                index = sys.argv.index("--output")
                if index + 1 < len(sys.argv):
                    output_path = Path(sys.argv[index + 1]).resolve()
            payload = {
                "schemaVersion": "1.1", "engine": "java-security-flow-analyzer",
                "status": "FAILED", "cpgStatus": "FAILED", "analysisMode": "UNEXPECTED_FAILURE",
                "message": f"Java安全流分析器异常：{type(exc).__name__}: {exc}",
                "findings": [], "findingCount": 0, "parseErrors": [traceback.format_exc()],
                "cpgStats": {}, "cpgArtifacts": {}, "protocolStats": {}, "timings": {},
            }
            raise SystemExit(_write(payload, output_path))
        except SystemExit:
            raise
        except Exception:
            raise SystemExit(1)

