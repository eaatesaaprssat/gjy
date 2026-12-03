"""Per-file Python import prefilter driven by protocol-rule SPEC metadata."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any


def _read(path: Path) -> str:
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return path.read_text(encoding=encoding)
        except (UnicodeDecodeError, OSError):
            continue
    return ""


def _imports(path: Path) -> set[str]:
    """Return fully-qualified names made visible by this file's import block."""
    try:
        tree = ast.parse(_read(path), filename=str(path))
    except SyntaxError:
        return set()
    result: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                result.add(f"{node.module}.{alias.name}")
    return result


def imports_for_file(path: Path) -> set[str]:
    imports = _imports(path)
    # ``open`` is provided by Python's implicit builtins module and therefore
    # has no textual import statement.  Treat an actual open(...) call as a
    # synthetic builtins.open import for flow-rule prefiltering only; crypto
    # protocol filtering still uses the explicit-import path below.
    try:
        tree = ast.parse(_read(path), filename=str(path))
    except SyntaxError:
        return imports
    if any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open"
           for node in ast.walk(tree)):
        imports.add("builtins.open")
    return imports


def _tokens(value: str) -> list[str]:
    return [item.lower() for item in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", value)]


def _raw_tokens(value: str) -> list[str]:
    return re.findall(r"[A-Za-z_][A-Za-z0-9_]*", value)


def _rule_root(rule: dict[str, Any]) -> str:
    text = f"{rule.get('LIBRARY', '')} {rule.get('SPEC', '')}".lower()
    if "cryptography" in text:
        return "cryptography"
    if "pycryptodome" in text or "crypto." in text:
        return "crypto"
    if "gmssl" in text:
        return "gmssl"
    if rule.get("SPEC") == "hashlib":
        return "hashlib"
    if "python.ssl" in text or "library ssl" in text:
        return "ssl"
    if "zuc" in text:
        return "zuc"
    return ""


def import_matches_spec(imported: str, rule: dict[str, Any]) -> bool:
    """Match a Python import to one logical SPEC without enabling its whole library."""
    imported_lower = imported.lower()
    imported_tokens = _tokens(imported)
    imported_raw_tokens = _raw_tokens(imported)
    spec = str(rule.get("SPEC", ""))
    spec_tokens = _tokens(spec)
    spec_raw_tokens = _raw_tokens(spec)
    root = _rule_root(rule)
    if not root or not imported_tokens:
        return False
    import_root = imported_tokens[0]
    if import_root == "cryptodome":
        import_root = "crypto"
    if root == "zuc" and import_root in {"pyzuc", "gmssl"}:
        pass
    elif import_root != root:
        return False

    canonical_import = imported.replace("Cryptodome.", "Crypto.", 1)
    if canonical_import in rule.get("IMPORTS", []):
        return True

    normalized_spec = ".".join(spec_tokens)
    if normalized_spec.startswith("python."):
        normalized_spec = normalized_spec[len("python."):]
    if imported_lower.endswith(".*"):
        return normalized_spec.startswith(imported_lower[:-1])
    if imported_lower == normalized_spec or normalized_spec.startswith(imported_lower + "."):
        # Python module/class names are case-sensitive.  Keep ``gmssl.sm4``
        # separate from the GmSSL-Python class ``gmssl.Sm4``.
        raw_import = ".".join(imported_raw_tokens)
        raw_spec = ".".join(spec_raw_tokens)
        return raw_spec == raw_import or raw_spec.startswith(raw_import + ".")
    imported_leaf = imported_tokens[-1]
    imported_raw_leaf = imported_raw_tokens[-1]
    if imported_raw_leaf in spec_raw_tokens[1:]:
        return True
    return bool(spec_raw_tokens and imported_raw_leaf == spec_raw_tokens[-1])


def filter_sources(project: Path, sources: list[Path], rules: list[dict[str, Any]]) -> dict[str, Any]:
    file_imports = {path: _imports(path) for path in sources}
    file_rule_ids: dict[Path, set[str]] = {}
    rule_by_id = {str(rule.get("ID", "")): rule for rule in rules}
    for path, imports in file_imports.items():
        file_rule_ids[path] = {
            rule_id for rule_id, rule in rule_by_id.items()
            if rule_id and any(import_matches_spec(imported, rule) for imported in imports)
        }

    eligible = [path for path in sources if file_rule_ids[path]]
    active_rule_ids = {rule_id for values in file_rule_ids.values() for rule_id in values}
    active_rules = [rule for rule in rules if str(rule.get("ID", "")) in active_rule_ids]
    matched_libraries = sorted({_rule_root(rule) for rule in active_rules if _rule_root(rule)})
    return {
        "eligible": eligible,
        "activeRules": active_rules,
        "matchedLibraries": matched_libraries,
        "fileLibraries": {
            str(path): sorted({_rule_root(rule_by_id[item]) for item in values if _rule_root(rule_by_id[item])})
            for path, values in file_rule_ids.items() if values
        },
        "fileRules": {str(path): sorted(values) for path, values in file_rule_ids.items() if values},
        "fileImports": {str(path): sorted(values) for path, values in file_imports.items() if values},
    }
