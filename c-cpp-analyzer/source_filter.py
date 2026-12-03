"""Per-file include prefilter driven by SPEC/IMPORT metadata in .ccrysl rules."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any


INCLUDE_RE = re.compile(r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", re.MULTILINE)
LIBRARY_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "openssl": (re.compile(r"(^|/)openssl/", re.I),),
    "gmssl": (re.compile(r"(^|/)gmssl/", re.I),),
    "mbedtls": (re.compile(r"(^|/)mbedtls/", re.I),),
    "libsodium": (re.compile(r"(^|/)(sodium\.h|sodium/)", re.I),),
}


def _library_key(name: str) -> str:
    lower = name.lower()
    for key in LIBRARY_PATTERNS:
        if key in lower:
            return key
    return re.sub(r"[^a-z0-9]+", "", lower)


def _read(path: Path) -> str:
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return path.read_text(encoding=encoding)
        except (UnicodeDecodeError, OSError):
            continue
    return ""


def filter_sources(project: Path, sources: list[Path], rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Return files and exact rules whose SPEC is exposed by a direct include.

    Unlike the previous library-wide filter, this intentionally does not make a
    caller eligible merely because it includes a local file that imports crypto.
    A source file without its own matching import/include is outside the scan.
    """
    rule_patterns: dict[str, list[re.Pattern[str]]] = {}
    rule_by_id: dict[str, dict[str, Any]] = {}
    rule_library: dict[str, str] = {}
    for rule in rules:
        rule_id = str(rule.get("ID", ""))
        if not rule_id:
            continue
        rule_by_id[rule_id] = rule
        rule_library[rule_id] = _library_key(str(rule.get("LIBRARY", "")))
        patterns = []
        for raw in rule.get("IMPORTS", []):
            try:
                patterns.append(re.compile(str(raw), re.I))
            except re.error:
                continue
        if not patterns:
            library = rule_library[rule_id]
            patterns.extend(LIBRARY_PATTERNS.get(
                library, (re.compile(re.escape(library), re.I),) if library else ()
            ))
        rule_patterns[rule_id] = patterns

    file_rule_ids: dict[Path, set[str]] = {}
    file_imports: dict[Path, list[str]] = {}
    for source in sources:
        source_text = _read(source)
        names = [item.replace("\\", "/") for item in INCLUDE_RE.findall(source_text)]
        file_imports[source] = names
        matched_rules: set[str] = set()
        for include in names:
            for rule_id, patterns in rule_patterns.items():
                if any(pattern.search(include) for pattern in patterns):
                    matched_rules.add(rule_id)
        for rule in rules:
            if any(re.search(r"\b" + re.escape(name) + r"\b", source_text)
                   for name in rule.get("PREFILTER_SYMBOLS", [])):
                matched_rules.add(rule["ID"])
        file_rule_ids[source] = matched_rules

    eligible = [source for source in sources if file_rule_ids[source]]
    active_rule_ids = {rule_id for values in file_rule_ids.values() for rule_id in values}
    active_rules = [rule for rule in rules if str(rule.get("ID", "")) in active_rule_ids]
    matched_libraries = sorted({
        rule_library[rule_id] for rule_id in active_rule_ids if rule_library.get(rule_id)
    })
    return {
        "eligible": eligible,
        "activeRules": active_rules,
        "matchedLibraries": matched_libraries,
        "fileLibraries": {
            str(path): sorted({rule_library[item] for item in values if rule_library.get(item)})
            for path, values in file_rule_ids.items() if values
        },
        "fileRules": {str(path): sorted(values) for path, values in file_rule_ids.items() if values},
        "fileImports": {str(path): values for path, values in file_imports.items() if values},
    }
