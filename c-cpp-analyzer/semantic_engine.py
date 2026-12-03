#!/usr/bin/env python3
"""Joern-CPG-backed CrySL-like protocol engine for C and C++."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dsl import load_rules


OPERATORS = "<operator>."
SECURE_RANDOM = re.compile(r"^(RAND_(bytes|priv_bytes|bytes_ex)|randombytes_buf|gmssl_rand_bytes|rand_bytes)$", re.I)
WEAK_RANDOM = re.compile(r"^(rand|random|srand|srandom)$", re.I)


@dataclass
class Value:
    source: str = "unknown"
    raw: Any = None
    known: bool = False
    hardcoded: bool = False
    secure_random: bool = False
    weak_random: bool = False
    byte_length: int | None = None
    origin: str = ""


@dataclass
class Frame:
    method: str
    context: str = ""
    values: dict[str, Value] = field(default_factory=dict)
    objects: dict[str, str] = field(default_factory=dict)
    fields: dict[str, dict[str, Value]] = field(default_factory=dict)
    random_seeds: dict[str, str] = field(default_factory=dict)


@dataclass
class ProtocolObject:
    object_id: str
    rule: dict[str, Any]
    state: str
    created_method: str
    file: str
    line: int
    history: list[str] = field(default_factory=list)
    event_count: int = 0
    order_violated: bool = False
    predicates: dict[str, str] = field(default_factory=dict)


def _clean(code: str) -> str:
    value = re.sub(r"^<global>\s+", "", (code or "").strip())
    value = re.sub(r"\s+", " ", value)
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    return value


def _canonical(code: str) -> str:
    value = _clean(code)
    value = re.sub(r"^\([_A-Za-z][_A-Za-z0-9\s\*]*\)\s*", "", value)
    value = value.lstrip("&*").strip()
    return re.sub(r"\s+", "", value)


def _argument(call: dict[str, Any], index: int) -> str:
    arguments = sorted(call.get("arguments", []), key=lambda item: int(item.get("index", 0)))
    return str(arguments[index].get("code", "")) if 0 <= index < len(arguments) else ""


def _null_literal(expression: str) -> bool:
    code = re.sub(r"^<unknown>\s*", "", expression.strip())
    code = re.sub(r"\s+", "", code)
    # Peel grouping and explicit pointer casts without matching identifier substrings.
    previous = None
    while previous != code:
        previous = code
        code = re.sub(r"^\([\w:<>]*\*+\)", "", code)
        code = re.sub(r"^(?:static_cast|reinterpret_cast|const_cast)<[^>]*\*>\((.*)\)$", r"\1", code)
        if code.startswith("(") and code.endswith(")"):
            code = code[1:-1]
    return code in {"NULL", "nullptr", "__null"} or bool(re.fullmatch(r"(?:0[xX]0+|0+)[uUlL]*", code))


class CppProtocolProject:
    def __init__(self, project: Path, facts: dict[str, Any], rules: list[dict[str, Any]],
                 file_rule_ids: dict[str, list[str]] | None = None):
        self.project = project.resolve()
        self.facts = facts
        self.rules = rules
        self.file_rule_ids = {
            str(path).replace("\\", "/").lower(): set(ids)
            for path, ids in (file_rule_ids or {}).items()
        }
        self.calls = [item for item in facts.get("calls", []) if not str(item.get("name", "")).startswith("<meta>")]
        self.calls_by_method: dict[str, list[dict[str, Any]]] = {}
        self.calls_by_id = {str(item.get("id")): item for item in self.calls}
        for call in self.calls:
            self.calls_by_method.setdefault(str(call.get("caller", "")), []).append(call)
        for calls in self.calls_by_method.values():
            calls.sort(key=lambda item: (int(item.get("line", 0)), int(item.get("column", 0)), int(item.get("id", 0))))
        self.parameters: dict[str, list[dict[str, Any]]] = {}
        for parameter in facts.get("parameters", []):
            self.parameters.setdefault(str(parameter.get("method", "")), []).append(parameter)
        for parameters in self.parameters.values():
            parameters.sort(key=lambda item: int(item.get("index", 0)))
        self.methods = {
            str(item.get("fullName", "")): item for item in facts.get("methods", [])
            if item.get("name") != "<global>" and self._is_project_method(item)
        }
        self.callees: dict[str, list[str]] = {}
        self.called_methods: set[str] = set()
        for edge in facts.get("callEdges", []):
            call_id, callee = str(edge.get("callId", "")), str(edge.get("callee", ""))
            self.callees.setdefault(call_id, []).append(callee)
            if callee in self.methods:
                self.called_methods.add(callee)
        self.ddg_in: dict[str, list[dict[str, Any]]] = {}
        for edge in facts.get("ddgEdges", []):
            self.ddg_in.setdefault(str(edge.get("target", "")), []).append(edge)
        self.cfg_in: dict[str, list[dict[str, Any]]] = {}
        for edge in facts.get("cfgEdges", []):
            self.cfg_in.setdefault(str(edge.get("target", "")), []).append(edge)
        self.ast_in: dict[str, list[dict[str, Any]]] = {}
        for edge in facts.get("astEdges", []):
            self.ast_in.setdefault(str(edge.get("target", "")), []).append(edge)
        self.assignments: dict[str, list[tuple[str, str, dict[str, Any]]]] = {}
        self.binding_for_call: dict[str, str] = {}
        self.global_values: dict[str, Value] = {}
        self.array_sizes: dict[tuple[str, str], int] = {}
        self._index_assignments()
        self.objects: dict[str, ProtocolObject] = {}
        self.findings: list[dict[str, Any]] = []
        self.reached: set[str] = set()
        self.alias_resolution_count = 0
        self.interprocedural_dispatch_count = 0
        self.ddg_trace_count = 0
        self.cpg_event_count = 0

    @staticmethod
    def _is_project_method(method: dict[str, Any]) -> bool:
        """Exclude unresolved/external C stubs from interprocedural traversal."""
        filename = str(method.get("file", "")).lower()
        return filename.endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"))

    @staticmethod
    def _object_key(rule_id: str, expression: str) -> str:
        return f"{rule_id}|{_canonical(expression)}"

    def _rule_allowed(self, rule: dict[str, Any], filename: str) -> bool:
        if not self.file_rule_ids:
            return True
        normalized = str(filename).replace("\\", "/").lower()
        for source, rule_ids in self.file_rule_ids.items():
            if normalized.endswith(source) or normalized.endswith(Path(source).name.lower()):
                return str(rule.get("ID", "")) in rule_ids
        return False

    def _index_assignments(self) -> None:
        for call in self.calls:
            if call.get("name") != "<operator>.alloc":
                continue
            match = re.search(r"([_A-Za-z][_A-Za-z0-9]*)\s*\[(\d+)\]", str(call.get("code", "")))
            if match:
                self.array_sizes[(str(call.get("caller", "")), match.group(1))] = int(match.group(2))
        for call in self.calls:
            if call.get("name") != "<operator>.assignment":
                continue
            lhs, rhs = _argument(call, 0), _argument(call, 1)
            if not lhs:
                continue
            self.assignments.setdefault(str(call.get("caller", "")), []).append((lhs, rhs, call))
            lhs_name = re.sub(r"\[[^]]*\]$", "", _canonical(lhs))
            declaration = lhs
            size = self.array_sizes.get((str(call.get("caller", "")), lhs_name))
            if size is not None:
                declaration = f"{lhs_name}[{size}]"
            if str(call.get("caller", "")).endswith(":<global>"):
                value = self._literal_value(rhs, declaration)
                value.origin = self._location(call)
                self.global_values[lhs_name] = value
            for inner in self.calls_by_method.get(str(call.get("caller", "")), []):
                if inner.get("name", "").startswith(OPERATORS):
                    continue
                if int(inner.get("line", 0)) == int(call.get("line", 0)) and str(inner.get("code", "")) in rhs:
                    self.binding_for_call[str(inner.get("id", ""))] = lhs_name

    def analyze(self) -> dict[str, Any]:
        roots = [name for name in self.methods if name not in self.called_methods]
        for method in roots:
            self._eval_method(method, [], [], Frame("<root>", context=f"root:{method}"), f"root:{method}")
        for method in self.methods:
            if method not in self.reached:
                self._eval_method(method, [], [], Frame("<root>", context=f"root:{method}"), f"root:{method}")
        self._check_incomplete()
        unique = {(f["ruleId"], f["file"], f["line"], f["api"], f["message"]): f for f in self.findings}
        findings = sorted(unique.values(), key=lambda item: (item["file"], item["line"], item["ruleId"]))
        return {"findings": findings, "stats": {
            "dslRuleCount": len(self.rules),
            "protocolObjectCount": len(self.objects),
            "protocolFindingCount": len(findings),
            "intraFindingCount": sum("INTRA" in item["category"] for item in findings),
            "interFindingCount": sum("INTER" in item["category"] for item in findings),
            "aliasResolutionCount": self.alias_resolution_count,
            "interproceduralDispatchCount": self.interprocedural_dispatch_count,
            "cpgBackedEventCount": self.cpg_event_count,
            "cpgUnmatchedCallCount": 0,
            "ddgTraceCount": self.ddg_trace_count,
        }}

    def _eval_method(self, method: str, actuals: list[str], stack: list[str], caller: Frame,
                     context: str) -> None:
        if method not in self.methods or method in stack or len(stack) >= 12:
            return
        self.reached.add(method)
        frame = Frame(method, context=context, values=copy.deepcopy(self.global_values))
        for index, parameter in enumerate(self.parameters.get(method, [])):
            name = str(parameter.get("name", ""))
            if not name or name == "void" or index >= len(actuals):
                continue
            actual = actuals[index]
            frame.values[name] = self._resolve_value(actual, caller)
            base = _canonical(actual)
            if actual.strip().startswith("&") or base in caller.fields:
                fields = caller.fields.setdefault(base, {})
                frame.fields[name] = fields if "*" in str(parameter.get("typeFullName", "")) or actual.strip().startswith("&") else fields.copy()
            for rule in self.rules:
                object_id = self._resolve_object(actual, caller, rule["ID"])
                if object_id:
                    frame.objects[self._object_key(rule["ID"], name)] = object_id
        for call in self.calls_by_method.get(method, []):
            name = str(call.get("name", ""))
            if name == "<operator>.assignment":
                self._apply_assignment(call, frame)
                continue
            if name.startswith(OPERATORS):
                continue
            if name == "memcpy":
                target = self._member(_argument(call, 0))
                if target:
                    copied = self._resolve_value(_argument(call, 1), frame)
                    length = self._resolve_value(_argument(call, 2), frame).raw
                    frame.fields.setdefault(target[0], {})[target[1]] = (
                        copied if copied.byte_length == length and isinstance(length, int) else Value()
                    )
            self._apply_secure_random(call, frame)
            matched_event = self._process_protocol_call(call, frame, stack + [method])
            local = next((callee for callee in self.callees.get(str(call.get("id", "")), []) if callee in self.methods), None)
            if local and local not in stack:
                self.interprocedural_dispatch_count += 1
                actual_arguments = [_argument(call, i) for i in range(len(call.get("arguments", [])))]
                self._eval_method(local, actual_arguments, stack + [method], frame,
                                  f"{frame.context}/call:{call.get('id')}")
            elif not matched_event:
                continue

    def _apply_assignment(self, call: dict[str, Any], frame: Frame) -> None:
        lhs, rhs = _argument(call, 0), _argument(call, 1)
        key = re.sub(r"\[[^]]*\]$", "", _canonical(lhs))
        if not key:
            return
        size = self.array_sizes.get((frame.method, key))
        declaration = f"{key}[{size}]" if size is not None else lhs
        value = copy.copy(self._resolve_value(rhs, frame, declaration=declaration))
        if not value.origin:
            value.origin = self._location(call)
        member = self._member(lhs)
        if member:
            if value.origin != self._location(call):
                value.origin += f" -> {self._location(call)} ({lhs})"
            frame.fields.setdefault(member[0], {})[member[1]] = value
        elif rhs.strip().startswith("&") or _canonical(rhs) in frame.fields:
            frame.fields[key] = frame.fields.setdefault(_canonical(rhs), {})
        else:
            frame.fields.pop(key, None)
        frame.values[key] = value
        for rule in self.rules:
            object_id = self._resolve_object(rhs, frame, rule["ID"])
            if object_id:
                frame.objects[self._object_key(rule["ID"], key)] = object_id
        self.alias_resolution_count += 1

    def _process_protocol_call(self, call: dict[str, Any], frame: Frame, stack: list[str]) -> bool:
        api = str(call.get("name", ""))
        matched_any = False
        for rule in self.rules:
            if not self._rule_allowed(rule, str(call.get("file", ""))):
                continue
            for event_name, alternatives in rule["EVENTS"].items():
                for alternative in alternatives:
                    if not re.search(alternative["api"], api, re.I):
                        continue
                    matched_any = True
                    bind = alternative.get("bind", "")
                    receiver_index = int(alternative.get("receiverArg", 0))
                    receiver_expr = _argument(call, receiver_index)
                    object_id = ""
                    if bind == "return":
                        object_id = f"{rule['ID']}:{frame.context}:{call.get('id')}"
                        lhs = self.binding_for_call.get(str(call.get("id", "")), "")
                        if lhs:
                            frame.objects[self._object_key(rule["ID"], lhs)] = object_id
                    elif bind == "receiver":
                        object_id = self._resolve_object(receiver_expr, frame, rule["ID"])
                        if not object_id:
                            # A bare free must not manufacture an unrelated protocol object.
                            if event_name == "free":
                                continue
                            object_id = f"{rule['ID']}:{frame.context}:{_canonical(receiver_expr)}"
                            frame.objects[self._object_key(rule["ID"], receiver_expr)] = object_id
                    elif bind == "call":
                        object_id = f"{rule['ID']}:{frame.context}:{call.get('id')}"
                    else:
                        object_id = self._resolve_object(receiver_expr, frame, rule["ID"])
                        if not object_id and receiver_expr:
                            if event_name == "free":
                                continue
                            # Preserve a pre-initialization object so ORDER can report the missing init.
                            object_id = f"{rule['ID']}:{frame.context}:{_canonical(receiver_expr)}"
                            frame.objects[self._object_key(rule["ID"], receiver_expr)] = object_id
                    if not object_id:
                        continue
                    obj = self.objects.get(object_id)
                    if obj is None:
                        obj = ProtocolObject(
                            object_id, rule, rule["ORDER"]["start"], frame.method,
                            str(call.get("file", "")), int(call.get("line", 0)),
                        )
                        self.objects[object_id] = obj
                    self._apply_event(obj, event_name, call, frame, stack)
                    break
        return matched_any

    def _apply_event(self, obj: ProtocolObject, event: str, call: dict[str, Any], frame: Frame, stack: list[str]) -> None:
        self.cpg_event_count += 1
        obj.event_count += 1
        scope = "INTER" if frame.method != obj.created_method else "INTRA"
        call_id = str(call.get("id", ""))
        evidence = f"CPG-CALL node={call_id}, caller={frame.method}, code={call.get('code', '')}"
        obj.history.append(evidence)
        for edge in self.cfg_in.get(call_id, [])[:1]:
            obj.history.append(f"CPG-CFG {edge.get('source')} -> {call_id}: {edge.get('sourceCode', '')}")
        ddg = self._ddg_trace(call_id)
        if ddg:
            self.ddg_trace_count += 1
            obj.history.append("CPG-DDG " + " <- ".join(ddg[:8]))
        next_state = next((target for source, name, target in obj.rule["ORDER"]["transitions"] if source == obj.state and name == event), None)
        if next_state is None:
            expected = [name for source, name, _ in obj.rule["ORDER"]["transitions"] if source == obj.state]
            obj.order_violated = True
            self._finding(obj, call, scope, "ORDER", "HIGH", "密码API调用顺序不符合协议",
                          f"状态{obj.state}不允许事件{event}",
                          f"当前状态={obj.state}, 实际事件={event}", stack,
                          f"下一步应为: {', '.join(expected) or '无'}")
        else:
            obj.state = next_state
            obj.history.append(f"{call.get('file')}:{call.get('line')} {event} -> {next_state}")
        if event in obj.rule.get("INVALIDATES", []):
            obj.predicates.clear()
        effects = obj.rule.get("ENSURES", {}).get(event, {})
        if effects:
            # Selecting a cipher starts a new setup. A null cipher in the next
            # Init_ex retains the setup and supplies any remaining material.
            cipher = _argument(call, effects["cipher"]) if "cipher" in effects else ""
            if cipher and not self._is_null(cipher, frame):
                obj.predicates = {"cipher": cipher}
            for name, index in effects.items():
                argument = _argument(call, index)
                if argument and not self._is_null(argument, frame):
                    obj.predicates[name] = argument
        if next_state is not None:
            for required in obj.rule.get("REQUIRES", {}).get(event, []):
                if required == "iv" and not re.search(r"(cbc|ctr|cfb|ofb|gcm|ccm|chacha)", obj.predicates.get("cipher", ""), re.I):
                    continue
                if required not in obj.predicates:
                    self._finding(obj, call, scope, "PREDICATE", "HIGH", "Update 前缺少初始化参数",
                                  f"同一密码上下文尚未提供 {required}", f"缺少 {required}", stack)
        for constraint in obj.rule.get("CONSTRAINTS", []):
            if constraint.get("event") == event:
                self._check_constraint(obj, constraint, call, frame, scope, stack)

    def _check_constraint(self, obj: ProtocolObject, constraint: dict[str, Any], call: dict[str, Any], frame: Frame, scope: str, stack: list[str]) -> None:
        if "unlessNullArgument" in constraint and self._is_null(_argument(call, constraint["unlessNullArgument"]), frame):
            return
        if "whenPositiveArgument" in constraint:
            length = self._resolve_value(_argument(call, constraint["whenPositiveArgument"]), frame)
            if not (length.known and isinstance(length.raw, int) and length.raw > 0):
                return
        when_argument = constraint.get("whenArgument")
        if when_argument is not None:
            when_value = self._resolve_value(_argument(call, int(when_argument)), frame)
            if not re.search(str(constraint.get("whenRegex", ".*")), when_value.source, re.I):
                return
        kind = constraint["kind"]
        if kind == "RETURN_CHECKED":
            if not self._return_checked(call):
                self._finding(obj, call, scope, "RETURN", "HIGH", "密码API返回值未检查",
                              constraint["message"], "调用结果被直接丢弃", stack,
                              "检查返回值并在失败时停止当前密码操作")
            return
        expression = _argument(call, int(constraint.get("argument", -1)))
        value = self._resolve_value(expression, frame)
        violation = False
        proven = True
        expected = constraint["message"]
        actual = f"来源={value.source}"
        if kind == "LENGTH":
            proven = value.byte_length is not None
            violation = proven and value.byte_length not in constraint.get("values", [])
            actual = f"长度={value.byte_length}, 来源={value.source}"
        elif kind == "MIN_BYTES":
            proven = value.byte_length is not None
            violation = proven and value.byte_length < int(constraint["values"][0])
            actual = f"可见缓冲区长度={value.byte_length}"
        elif kind == "REVIEW":
            self._finding(obj, call, scope, "REVIEW", "MEDIUM", "需核验底层密码原语用途", expected, expression, stack)
            return
        elif kind == "MIN":
            proven = isinstance(value.raw, int)
            violation = proven and value.raw < int(constraint["value"])
            actual = f"值={value.raw}, 来源={value.source}"
        elif kind == "MAX":
            proven = isinstance(value.raw, int)
            violation = proven and value.raw > int(constraint["value"])
            actual = f"值={value.raw}, 来源={value.source}"
        elif kind == "ALLOWED":
            violation = not any(str(item).lower() in value.source.lower() for item in constraint.get("values", []))
        elif kind in {"NOT_CONTAINS", "RAW_MESSAGE"}:
            violation = any(item.lower() in value.source.lower() for item in constraint.get("values", []))
        elif kind == "SECURE_SOURCE":
            proven = value.secure_random
            violation = value.hardcoded or value.weak_random
            if violation and value.origin:
                actual += f"，来源位置={value.origin}"
        elif kind == "PRIVATE_RANDOM":
            proven = "RAND_priv_bytes" in value.source
            violation = value.secure_random and not proven
        elif kind == "NOT_HARDCODED":
            proven = value.known
            violation = value.hardcoded
        elif kind == "SM2_SETUP":
            prior_names = {
                str(item.get("name", "")) for item in self.calls_by_method.get(str(call.get("caller", "")), [])
                if int(item.get("line", 0)) < int(call.get("line", 0))
            }
            required = {"EVP_PKEY_CTX_set1_id", "EVP_MD_CTX_set_pkey_ctx"}
            missing = sorted(required - prior_names)
            proven = not missing
            violation = bool(missing)
            actual = "缺少前置调用=" + ", ".join(missing) if missing else "SM2 ID与PKEY_CTX已配置"
        elif kind == "NON_NULL":
            violation = not expression or self._is_null(expression, frame)
        elif kind == "FORBIDDEN":
            violation = True
        else:
            proven = False
        if violation:
            severity = "MEDIUM" if kind in {"PRIVATE_RANDOM", "NOT_HARDCODED", "RAW_MESSAGE"} else "HIGH"
            self._finding(obj, call, scope, "CONSTRAINT", severity, "密码API参数违反DSL约束",
                          expected, actual, stack)
        elif not proven and obj.rule.get("POLICY", "WHITELIST").upper() == "WHITELIST":
            self._finding(obj, call, scope, "UNPROVEN", "MEDIUM", "无法证明参数符合白名单",
                          expected, actual, stack)

    def _is_null(self, expression: str, frame: Frame) -> bool:
        if re.match(r"^(?:\([\w\s:*]+\)\s*)*&", _clean(expression)):
            return False
        value = self._resolve_value(expression, frame)
        return (_null_literal(expression) or _null_literal(value.source)
                or (value.known and isinstance(value.raw, int) and value.raw == 0))

    def _resolve_object(self, expression: str, frame: Frame, rule_id: str) -> str:
        key = _canonical(expression)
        scoped_key = self._object_key(rule_id, key)
        if scoped_key in frame.objects:
            return frame.objects[scoped_key]
        value = frame.values.get(key)
        if value:
            source_key = self._object_key(rule_id, value.source)
            if source_key in frame.objects:
                return frame.objects[source_key]
        return ""

    def _return_checked(self, call: dict[str, Any]) -> bool:
        """Recognize direct checks and assign-then-check idioms from CPG AST/calls."""
        call_id = str(call.get("id", ""))
        queue, seen = [call_id], set()
        check_tokens = ("condition", "conditional", "equals", "notEquals", "greater", "lessThan",
                        "logical", "not", "return")
        while queue and len(seen) < 12:
            node = queue.pop(0)
            if node in seen:
                continue
            seen.add(node)
            for edge in self.ast_in.get(node, []):
                name = str(edge.get("sourceName", "")).lower()
                label = str(edge.get("sourceLabel", "")).lower()
                if any(token.lower() in name for token in check_tokens) or label == "control_structure":
                    return True
                queue.append(str(edge.get("source", "")))
        # Also support: int ok = EVP_...(); if (ok != 1) ...
        lhs = self.binding_for_call.get(call_id, "")
        if lhs:
            line = int(call.get("line", 0))
            caller = str(call.get("caller", ""))
            for later in self.calls_by_method.get(caller, []):
                if int(later.get("line", 0)) < line:
                    continue
                lname = str(later.get("name", "")).lower()
                lcode = str(later.get("code", ""))
                if re.search(rf"\b{re.escape(lhs)}\b", lcode) and any(token.lower() in lname for token in check_tokens):
                    return True
        return False

    @staticmethod
    def _member(expression: str):
        match = re.fullmatch(r"(\w+)(?:->|\.)(\w+)", _canonical(expression))
        return match.groups() if match else None

    def _resolve_value(self, expression: str, frame: Frame, declaration: str = "") -> Value:
        code = _clean(expression)
        key = re.sub(r"\[[^]]*\]$", "", _canonical(code))
        member = self._member(code)
        if member:
            return frame.fields.get(member[0], {}).get(member[1], Value(source=code))
        if key in frame.values:
            self.alias_resolution_count += 1
            return frame.values[key]
        return self._literal_value(code, declaration)

    def _literal_value(self, expression: str, declaration: str = "") -> Value:
        code = _clean(expression)
        array_size = re.search(r"\[(\d+)\]", declaration)
        string_match = re.fullmatch(r'(?:u8|u|U|L)?"(.*)"', code, re.S)
        if string_match:
            try:
                decoded = bytes(string_match.group(1), "utf-8").decode("unicode_escape").encode()
            except UnicodeError:
                decoded = string_match.group(1).encode()
            length = int(array_size.group(1)) if array_size else len(decoded)
            return Value(code, decoded, True, True, False, False, length)
        number = re.fullmatch(r"[-+]?(?:0x[0-9a-fA-F]+|\d+)[uUlL]*", code)
        if number:
            cleaned = re.sub(r"[uUlL]+$", "", code)
            raw = int(cleaned, 0)
            return Value(code, raw, True, True, False, False, None)
        if code.startswith("{") and code.endswith("}"):
            entries = [item for item in code[1:-1].split(",") if item.strip()]
            length = int(array_size.group(1)) if array_size else len(entries)
            return Value(code, entries, True, True, False, False, length)
        if SECURE_RANDOM.search(code):
            return Value(code, known=False, secure_random=True)
        if WEAK_RANDOM.search(code):
            return Value(code, known=False, weak_random=True)
        return Value(code or "unknown", known=False)

    @staticmethod
    def _location(call: dict[str, Any]) -> str:
        return f"{call.get('file')}:{call.get('line')}"

    def _apply_secure_random(self, call: dict[str, Any], frame: Frame) -> None:
        name = str(call.get("name", ""))
        if SECURE_RANDOM.match(name):
            target = _canonical(_argument(call, 0))
            length_value = self._resolve_value(_argument(call, 1), frame)
            value = Value(
                f"{name}({_argument(call, 0)}, {_argument(call, 1)})",
                known=length_value.known, secure_random=True,
                byte_length=length_value.raw if isinstance(length_value.raw, int) else None,
            )
            member = self._member(target)
            if member:
                frame.fields.setdefault(member[0], {})[member[1]] = value
            frame.values[target] = value
        elif name in {"srand", "srandom"}:
            frame.random_seeds[name[1:]] = self._location(call)
        elif WEAK_RANDOM.match(name):
            lhs = self.binding_for_call.get(str(call.get("id", "")), "")
            if lhs:
                origin = self._location(call)
                if name in frame.random_seeds:
                    origin += f"，同函数前序播种位置={frame.random_seeds[name]}"
                frame.values[lhs] = Value(str(call.get("code", name)), weak_random=True, origin=origin)

    def _ddg_trace(self, target: str, maximum: int = 20) -> list[str]:
        queue, seen, result = [target], set(), []
        while queue and len(seen) < maximum:
            node = queue.pop(0)
            if node in seen:
                continue
            seen.add(node)
            for edge in self.ddg_in.get(node, []):
                source = str(edge.get("source", ""))
                code = str(edge.get("sourceCode", "") or edge.get("variable", "")).strip()
                if code and code not in result:
                    result.append(code)
                if source and source not in seen:
                    queue.append(source)
        return result

    def _finding(self, obj: ProtocolObject, call: dict[str, Any], scope: str, suffix: str,
                 severity: str, title: str, message: str, actual: str, stack: list[str],
                 expected: str | None = None) -> None:
        safe_expected = expected or message
        if suffix == "ORDER":
            recommendation = f"在调用{call.get('name', '')}前先完成协议要求的步骤：{safe_expected}。"
        elif suffix == "RETURN":
            recommendation = "判断返回值是否为成功值；失败时立即停止当前密码操作、清理上下文并传播错误。"
        elif suffix == "UNPROVEN":
            recommendation = f"补充可由CPG追踪的长度或来源证据，证明参数满足：{message}。"
        else:
            recommendation = f"修改该API参数，使其满足白名单要求：{message}；当前检测到{actual}。"
        self.findings.append({
            "ruleId": f"{obj.rule['ID']}-{suffix}", "title": title, "severity": severity,
            "category": f"CPG协议-{scope}", "algorithm": obj.rule["SPEC"],
            "file": str(call.get("file", "")), "line": int(call.get("line", 0)),
            "column": int(call.get("column", 0)), "api": str(call.get("name", "")),
            "message": message, "actual": actual, "expected": safe_expected,
            "evidence": str(call.get("code", "")),
            "recommendation": recommendation,
            "confidence": "HIGH-CPG-SEMANTIC", "dataFlow": [*stack, *obj.history],
            "standardBasis": obj.rule.get("STANDARD", ""),
        })

    def _check_incomplete(self) -> None:
        for obj in self.objects.values():
            accepting = obj.rule["ORDER"].get("accepting", [])
            if accepting and obj.state not in accepting and not obj.order_violated:
                self.findings.append({
                    "ruleId": f"{obj.rule['ID']}-INCOMPLETE", "title": "密码API协议未完成",
                    "severity": "MEDIUM", "category": "CPG协议-INTRA",
                    "algorithm": obj.rule["SPEC"], "file": obj.file, "line": obj.line,
                    "column": 0, "api": obj.rule["SPEC"], "message": f"最终状态为{obj.state}",
                    "actual": " -> ".join(obj.history), "expected": "接受状态: " + ", ".join(accepting),
                    "evidence": obj.history[-1] if obj.history else "", "recommendation": "补齐终结或释放调用。",
                    "confidence": "MEDIUM-CPG-SEMANTIC", "dataFlow": obj.history,
                    "standardBasis": obj.rule.get("STANDARD", ""),
                })


def analyze_protocols(project: Path, facts: dict[str, Any], rule_dir: Path | None = None,
                      rules: list[dict[str, Any]] | None = None,
                      file_rule_ids: dict[str, list[str]] | None = None) -> dict[str, Any]:
    return CppProtocolProject(project, facts, rules if rules is not None else load_rules(rule_dir), file_rule_ids).analyze()
