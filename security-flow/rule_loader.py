"""Loader and import matching for CrySL-inspired security-flow rules."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable


class FlowRuleError(ValueError):
    pass


def load_flow_rules(directories: Iterable[Path]) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for directory in directories:
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*.flow.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError) as exc:
                raise FlowRuleError(f"{path}: {exc}") from exc
            documents = document if isinstance(document, list) else [document]
            for rule in documents:
                missing = [key for key in ("ID", "SPEC", "CATEGORY", "EVENTS") if not rule.get(key)]
                if missing:
                    raise FlowRuleError(f"{path}: missing {missing}")
                rule["sourceFile"] = str(path)
                rules.append(rule)
    if not rules:
        raise FlowRuleError("no *.flow.json rules found")
    return rules


def matching_rule_ids(imports: Iterable[str], rules: list[dict[str, Any]]) -> set[str]:
    result: set[str] = set()
    for rule in rules:
        patterns = rule.get("IMPORTS", [])
        if any(re.search(pattern, imported, re.I) for pattern in patterns for imported in imports):
            result.add(str(rule["ID"]))
    return result

