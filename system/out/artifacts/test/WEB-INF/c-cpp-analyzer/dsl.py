#!/usr/bin/env python3
"""Parser for the compact C/C++ CrySL-like rule language (.ccrysl)."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any


class DslError(ValueError):
    pass


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def parse_rule(path: Path) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "ID": "", "SPEC": "", "LIBRARY": "", "IMPORTS": [], "STANDARD": "",
        "POLICY": "WHITELIST", "EVENTS": {}, "ORDER": {
            "start": "START", "accepting": [], "transitions": [],
        }, "CONSTRAINTS": [], "sourceFile": path.name,
    }
    for line_number, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            tokens = shlex.split(stripped, comments=True, posix=True)
        except ValueError as exc:
            raise DslError(f"{path.name}:{line_number}: {exc}") from exc
        if not tokens:
            continue
        keyword = tokens[0].upper()
        try:
            if keyword == "RULE":
                rule["ID"] = tokens[1]
            elif keyword in {"SPEC", "LIBRARY", "STANDARD", "POLICY"}:
                rule[keyword] = " ".join(tokens[1:])
            elif keyword == "IMPORT":
                # C/C++ SPEC names describe protocol objects, while source files
                # import headers.  IMPORT explicitly maps a rule to the header
                # regex that makes its SPEC visible to a translation unit.
                rule["IMPORTS"].append(" ".join(tokens[1:]))
            elif keyword == "START":
                rule["ORDER"]["start"] = tokens[1]
            elif keyword == "ACCEPT":
                rule["ORDER"]["accepting"].extend(tokens[1:])
            elif keyword == "EVENT":
                # EVENT name CALL regex [BIND return|receiver|call] [RECEIVER n]
                name = tokens[1]
                if tokens[2].upper() != "CALL":
                    raise DslError("EVENT需要CALL")
                event: dict[str, Any] = {"api": tokens[3]}
                index = 4
                while index < len(tokens):
                    option = tokens[index].upper()
                    if option == "BIND":
                        event["bind"] = tokens[index + 1].lower()
                        index += 2
                    elif option == "RECEIVER":
                        event["receiverArg"] = int(tokens[index + 1])
                        index += 2
                    else:
                        raise DslError(f"未知EVENT选项{tokens[index]}")
                rule["EVENTS"].setdefault(name, []).append(event)
            elif keyword == "ORDER":
                rule["ORDER"]["transitions"].append([tokens[1], tokens[2], tokens[3]])
            elif keyword == "INVALIDATES":
                rule.setdefault("INVALIDATES", []).append(tokens[1])
            elif keyword == "ENSURES":
                # ENSURES event predicate ARG n (non-null material was supplied)
                rule.setdefault("ENSURES", {}).setdefault(tokens[1], {})[tokens[2]] = int(tokens[4])
            elif keyword == "REQUIRES":
                rule.setdefault("REQUIRES", {}).setdefault(tokens[1], []).append(tokens[2])
            elif keyword == "CONSTRAINT":
                # CONSTRAINT event ARG n KIND [value] [WHENARG n regex] MESSAGE text
                event = tokens[1]
                if tokens[2].upper() != "ARG":
                    raise DslError("CONSTRAINT需要ARG")
                argument = int(tokens[3])
                kind = tokens[4].upper()
                message_index = next(i for i, token in enumerate(tokens) if token.upper() == "MESSAGE")
                when_index = next((i for i, token in enumerate(tokens) if token.upper() == "WHENARG"), -1)
                positive_index = next((i for i, token in enumerate(tokens) if token.upper() == "WHENPOS"), -1)
                unless_null_index = next((i for i, token in enumerate(tokens) if token.upper() == "UNLESSNULL"), -1)
                value_end = min(i for i in (when_index, positive_index, unless_null_index, message_index) if i >= 0)
                values = tokens[5:value_end]
                constraint: dict[str, Any] = {
                    "event": event, "argument": argument, "kind": kind,
                    "message": " ".join(tokens[message_index + 1:]),
                }
                if values:
                    if kind in {"LENGTH", "ALLOWED"}:
                        constraint["values"] = [int(v, 0) if v.lstrip("-").isdigit() else v for v in _csv(values[0])]
                    elif kind in {"MIN", "MAX"}:
                        constraint["value"] = int(values[0], 0)
                    else:
                        constraint["values"] = _csv(values[0])
                if when_index >= 0:
                    constraint["whenArgument"] = int(tokens[when_index + 1])
                    constraint["whenRegex"] = tokens[when_index + 2]
                if positive_index >= 0:
                    constraint["whenPositiveArgument"] = int(tokens[positive_index + 1])
                if unless_null_index >= 0:
                    constraint["unlessNullArgument"] = int(tokens[unless_null_index + 1])
                rule["CONSTRAINTS"].append(constraint)
            elif keyword == "END":
                break
            else:
                raise DslError(f"未知关键字{tokens[0]}")
        except (IndexError, StopIteration, ValueError) as exc:
            if isinstance(exc, DslError):
                raise
            raise DslError(f"{path.name}:{line_number}: 无效语法: {stripped}") from exc
    missing = [name for name in ("ID", "SPEC", "LIBRARY") if not rule.get(name)]
    if missing or not rule["EVENTS"] or not rule["ORDER"]["transitions"]:
        raise DslError(f"{path.name}: 规则不完整，缺少{missing or ['EVENTS/ORDER']}")
    rule["ORDER"]["accepting"] = list(dict.fromkeys(rule["ORDER"]["accepting"]))
    return rule


def load_rules(directory: Path | None = None) -> list[dict[str, Any]]:
    root = directory or Path(__file__).resolve().parent / "rules"
    rules = [parse_rule(path) for path in sorted(root.rglob("*.ccrysl"))]
    if not rules:
        raise DslError(f"未在{root}找到.ccrysl规则")
    return rules
