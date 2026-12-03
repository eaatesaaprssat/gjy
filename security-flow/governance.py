"""Attach source-based sensitive-data facts to language reports."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sensitive-data-analyzer"))
from catalog_flow import attach, catalog_path

from collections import defaultdict
import re

GUARDS = {"requireAdmin", "requireRole", "requirePermission", "checkPermission", "require_permission"}
SENSITIVE = {"exportPrivateKey", "destroyKey", "deleteKey", "rotateKey", "export_private_key",
             "destroy_key", "delete_key", "rotate_key", "C_DestroyObject"}


def authorization_sources(paths):
    """Include authorization candidates even if a file has no cryptographic import."""
    guard_pattern = re.compile(r"\b(?:" + "|".join(sorted(GUARDS)) + r")\s*\(")
    for path in paths:
        try:
            if guard_pattern.search(path.read_text(encoding="utf-8-sig", errors="replace")):
                yield path
        except OSError:
            continue


def authorization_paths(facts):
    graph, calls = defaultdict(set), defaultdict(list)
    for edge in facts.get("cfgEdges", []):
        graph[str(edge["source"])].add(str(edge["target"]))
    for call in facts.get("calls", []):
        calls[call.get("caller")].append(call)

    def reachable(starts, blocked):
        todo, seen = list(starts), set()
        while todo:
            node = todo.pop()
            if node in seen or node in blocked:
                continue
            seen.add(node)
            todo.extend(graph[node] - seen)
        return seen

    findings = []
    for method in facts.get("methods", []):
        nodes = calls.get(method.get("fullName"), [])
        guards = {str(c["id"]) for c in nodes if c.get("name") in GUARDS}
        sinks = [c for c in nodes if c.get("name") in SENSITIVE]
        if not guards or not sinks:
            continue
        starts = [str(v) for v in method.get("cfgEntries", [])]
        without = reachable(starts, guards)
        via = reachable(guards & reachable(starts, set()), set())
        for sink in sinks:
            if str(sink["id"]) not in without & via:
                continue
            message = "同一敏感调用既能从权限检查候选点到达，也有路径跳过该检查，请核对分支与上层授权"
            findings.append(dict(ruleId="GOV-AC-CONDITIONAL-GUARD",title=message,message=message,
                category="ACCESS_CONTROL",algorithm="Authorization",severity="MEDIUM",confidence="CPG-REVIEW",
                file=sink.get("file",""),line=sink.get("line",0),column=sink.get("column",0),
                api=sink["name"],evidence="同方法 CFG 可达性",actual="存在跳过检查的路径",
                expected="敏感操作具有适当授权",recommendation="核对调用者、入口和业务分支",
                standardBasis="项目访问控制检查",dataFlow=[]))
    return findings


def enrich(payload, project, language, facts=None):
    artifact = payload.get("cpgArtifacts", {}).get("facts")
    if facts is None and artifact and Path(artifact).is_file():
        facts = json.loads(Path(artifact).read_text(encoding="utf-8-sig"))
        if isinstance(facts, list):
            facts = {k: v for part in facts for k, v in part.items()}
    facts = facts or {}
    attach(payload, project, facts)
    payload.setdefault("findings", []).extend(authorization_paths(facts))
    payload["findingCount"] = len(payload["findings"])
    for field, key in (("ruleStats", "ruleId"), ("algorithmStats", "algorithm")):
        counts = {}
        for finding in payload["findings"]:
            name = finding.get(key, "Governance")
            counts[name] = counts.get(name, 0) + 1
        payload[field] = counts
    return payload
