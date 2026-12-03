#!/usr/bin/env python3
"""CrySL-like protocol semantics for Python crypto APIs.

The engine uses source AST for precise Python object/argument binding and Joern
CPG facts for the project-wide call graph and evidence.  It checks both local
(INTRA) and caller-to-callee (INTER) event sequences.
"""

from __future__ import annotations

import ast
import copy
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


EXCLUDED_DIRS = {".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__", ".venv", "venv", "env", "site-packages", "node_modules", "dist", "build", "joern", ".crypto-sast-reports", ".crypto-sast-work"}


@dataclass
class Value:
    value: Any = None
    source: str = "unknown"
    hardcoded: bool = False
    secure_random: bool = False
    weak_random: bool = False
    known: bool = False

    @property
    def byte_length(self) -> int | None:
        if isinstance(self.value, (bytes, bytearray, str, list, tuple)):
            return len(self.value if not isinstance(self.value, str) else self.value.encode("utf-8"))
        return None


@dataclass
class FunctionModel:
    name: str
    qualified: str
    file: str
    params: list[str]
    body: list[ast.stmt]
    aliases: dict[str, str]
    owner_class: str = ""


@dataclass
class HeapObject:
    object_id: str
    class_name: str
    file: str
    line: int


@dataclass
class ObjectState:
    object_id: str
    spec: str
    rule: dict[str, Any]
    state: str
    file: str
    line: int
    created_function: str
    history: list[str] = field(default_factory=list)
    seen_values: dict[str, set[str]] = field(default_factory=dict)
    counters: dict[str, int] = field(default_factory=dict)
    bindings: dict[str, str] = field(default_factory=dict)
    last_cpg_call_id: str = ""
    last_cpg_caller: str = ""


@dataclass
class EvalResult:
    object_id: str = ""
    value: Value = field(default_factory=Value)


@dataclass
class PredicateFact:
    name: str
    arguments: tuple[str, ...]
    producer: str
    file: str
    line: int
    event: str


@dataclass
class Frame:
    function: FunctionModel
    objects: dict[str, str] = field(default_factory=dict)
    values: dict[str, Value] = field(default_factory=dict)
    context: str = "global"


class ProtocolProject:
    def __init__(self, root: Path, rules: list[dict[str, Any]], cpg_facts: dict[str, Any] | None = None,
                 file_rule_ids: dict[str, list[str]] | None = None):
        self.root = root.resolve()
        self.rules = rules
        self.file_rule_ids = {
            str(path).replace("\\", "/").lower(): set(ids)
            for path, ids in (file_rule_ids or {}).items()
        }
        self.cpg_facts = cpg_facts or {}
        self.functions: dict[str, FunctionModel] = {}
        self.short_functions: dict[str, list[str]] = {}
        self.class_methods: dict[str, dict[str, str]] = {}
        self.file_global_values: dict[str, dict[str, Value]] = {}
        self.reached_functions: set[str] = set()
        self.objects: dict[str, ObjectState] = {}
        self.heap_objects: dict[str, HeapObject] = {}
        self.field_values: dict[tuple[str, str], Value] = {}
        self.field_objects: dict[tuple[str, str], str] = {}
        self.field_sensitive_read_count = 0
        self.findings: list[dict[str, Any]] = []
        self.global_seen_values: dict[str, set[str]] = {}
        self.predicates: dict[tuple[str, tuple[str, ...]], PredicateFact] = {}
        self.negated_predicates: dict[tuple[str, tuple[str, ...]], PredicateFact] = {}
        self.predicate_generated_count = 0
        self.predicate_negated_count = 0
        self.requires_satisfied_count = 0
        self.requires_unsatisfied_count = 0
        self.cpg_backed_event_count = 0
        self.cpg_unmatched_call_count = 0
        self.cpg_calls_by_line: dict[int, list[dict[str, Any]]] = {}
        for cpg_call in self.cpg_facts.get("calls", []):
            self.cpg_calls_by_line.setdefault(int(cpg_call.get("line", 0) or 0), []).append(cpg_call)
        self.cpg_cfg_in: dict[str, list[dict[str, Any]]] = {}
        self.cpg_cfg_out: dict[str, list[str]] = {}
        for edge in self.cpg_facts.get("cfgEdges", []):
            self.cpg_cfg_in.setdefault(str(edge.get("target", "")), []).append(edge)
            self.cpg_cfg_out.setdefault(str(edge.get("source", "")), []).append(str(edge.get("target", "")))
        self.cpg_ddg_in: dict[str, list[dict[str, Any]]] = {}
        for edge in self.cpg_facts.get("ddgEdges", []):
            self.cpg_ddg_in.setdefault(str(edge.get("target", "")), []).append(edge)
        self.cpg_edges = {(edge.get("caller", ""), edge.get("callee", "")) for edge in self.cpg_facts.get("callEdges", [])}
        self.cpg_callees_by_call: dict[str, list[str]] = {}
        for edge in self.cpg_facts.get("callEdges", []):
            self.cpg_callees_by_call.setdefault(str(edge.get("callId", "")), []).append(str(edge.get("callee", "")))
        self.cpg_field_definitions: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self.cpg_field_definition_nodes: set[str] = set()
        self.cpg_field_use_nodes: set[str] = set()
        self.cpg_field_def_use_edges: set[tuple[str, str, str, str]] = set()
        self.return_object_propagation_count = 0
        self.ddg_value_refinement_count = 0
        self.cfg_validated_transition_count = 0
        self.callgraph_dispatch_count = 0
        self._load_project()

    def _rules_for_file(self, filename: str) -> list[dict[str, Any]]:
        if not self.file_rule_ids:
            return self.rules
        normalized = filename.replace("\\", "/").lower()
        allowed = self.file_rule_ids.get(normalized, set())
        return [rule for rule in self.rules if str(rule.get("ID", "")) in allowed]

    def _rule_allowed(self, rule: dict[str, Any], filename: str) -> bool:
        if not self.file_rule_ids:
            return True
        normalized = filename.replace("\\", "/").lower()
        return str(rule.get("ID", "")) in self.file_rule_ids.get(normalized, set())

    def analyze(self) -> dict[str, Any]:
        called = self._called_functions()
        roots = [
            name for name, model in self.functions.items()
            if model.name == "<module>" or (not model.owner_class and name not in called)
        ]
        for name in roots:
            self._eval_function(name, [], [], [], {}, {}, {})
        # Functions that contain a local crypto object remain useful entry points even if unresolved calls exist.
        for name, model in self.functions.items():
            if name not in self.reached_functions and not model.owner_class:
                self._eval_function(name, [], [], [], {}, {}, {})
        self._check_incomplete()
        unique: dict[tuple[Any, ...], dict[str, Any]] = {}
        for finding in self.findings:
            key = (finding["ruleId"], finding["file"], finding["line"], finding["api"], finding["message"])
            unique[key] = finding
        findings = sorted(unique.values(), key=lambda item: (item["file"], item["line"], item["ruleId"]))
        return {
            "findings": findings,
            "stats": {
                "semanticRuleCount": len(self.rules),
                "protocolObjectCount": len(self.objects),
                "protocolFindingCount": len(findings),
                "intraFindingCount": sum("INTRA" in f["category"] for f in findings),
                "interFindingCount": sum("INTER" in f["category"] for f in findings),
                "cpgCallCount": len(self.cpg_facts.get("calls", [])),
                "cpgCallEdgeCount": len(self.cpg_facts.get("callEdges", [])),
                "activePredicateCount": len(self.predicates),
                "predicateGeneratedCount": self.predicate_generated_count,
                "predicateNegatedCount": self.predicate_negated_count,
                "requiresSatisfiedCount": self.requires_satisfied_count,
                "requiresUnsatisfiedCount": self.requires_unsatisfied_count,
                "heapObjectCount": len(self.heap_objects),
                "fieldValueCount": len(self.field_values),
                "fieldObjectCount": len(self.field_objects),
                "fieldSensitiveReadCount": self.field_sensitive_read_count,
                "cpgBackedEventCount": self.cpg_backed_event_count,
                "cpgUnmatchedCallCount": self.cpg_unmatched_call_count,
                "cpgAstEdgeCount": len(self.cpg_facts.get("astEdges", [])),
                "cpgCfgEdgeCount": len(self.cpg_facts.get("cfgEdges", [])),
                "cpgDdgEdgeCount": len(self.cpg_facts.get("ddgEdges", [])),
                "returnObjectPropagationCount": self.return_object_propagation_count,
                "ddgValueRefinementCount": self.ddg_value_refinement_count,
                "cfgValidatedTransitionCount": self.cfg_validated_transition_count,
                "callGraphDispatchCount": self.callgraph_dispatch_count,
                "cpgFieldDefinitionCount": len(self.cpg_field_definition_nodes),
                "cpgFieldUseCount": len(self.cpg_field_use_nodes),
                "cpgFieldDefUseCount": len(self.cpg_field_def_use_edges),
            },
        }

    def _load_project(self) -> None:
        files = [self.root] if self.root.is_file() else list(_python_files(self.root))
        base = self.root.parent if self.root.is_file() else self.root
        for path in files:
            try:
                source = path.read_text(encoding="utf-8-sig")
                tree = ast.parse(source, filename=str(path))
            except (OSError, UnicodeError, SyntaxError):
                continue
            aliases = _aliases(tree)
            relative = str(path.relative_to(base)).replace("\\", "/")
            global_values: dict[str, Value] = {}
            for item in tree.body:
                if isinstance(item, (ast.Assign, ast.AnnAssign)):
                    value_node = item.value
                    targets = item.targets if isinstance(item, ast.Assign) else [item.target]
                    value = _resolve_value(value_node, global_values, aliases)
                    for target_node in targets:
                        if isinstance(target_node, ast.Name):
                            global_values[target_node.id] = value
            self.file_global_values[relative] = global_values
            module_body = [item for item in tree.body if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            module_name = f"{relative}::<module>"
            self._add_function(FunctionModel("<module>", module_name, relative, [], module_body, aliases))
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._add_function(FunctionModel(node.name, f"{relative}::{node.name}", relative, [arg.arg for arg in node.args.args], node.body, aliases))
            parent_of: dict[ast.AST, ast.AST] = {}
            for parent in ast.walk(tree):
                for child in ast.iter_child_nodes(parent):
                    parent_of[child] = parent
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                parent = parent_of.get(node)
                if isinstance(parent, (ast.Module, ast.ClassDef)):
                    continue
                self._add_function(FunctionModel(
                    node.name,
                    f"{relative}::{node.name}@{getattr(node, 'lineno', 0)}",
                    relative,
                    [arg.arg for arg in node.args.args],
                    node.body,
                    aliases,
                ))
            # Include classes nested in functions as well as top-level classes.
            # Python frequently uses local wrapper classes to transport crypto
            # configuration through fields.
            for node in ast.walk(tree):
                if not isinstance(node, ast.ClassDef):
                    continue
                for method in node.body:
                    if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        self._add_function(FunctionModel(
                            method.name,
                            f"{relative}::{node.name}.{method.name}@{getattr(node, 'lineno', 0)}",
                            relative,
                            [arg.arg for arg in method.args.args],
                            method.body,
                            aliases,
                            node.name,
                        ))

    def _add_function(self, model: FunctionModel) -> None:
        self.functions[model.qualified] = model
        if model.owner_class:
            self.class_methods.setdefault(model.owner_class, {})[model.name] = model.qualified
        else:
            self.short_functions.setdefault(model.name, []).append(model.qualified)

    def _called_functions(self) -> set[str]:
        called: set[str] = set()
        for model in self.functions.values():
            for node in ast.walk(ast.Module(body=model.body, type_ignores=[])):
                if isinstance(node, ast.Call):
                    target = self._resolve_local_call(_call_name(node, model.aliases))
                    if target:
                        called.add(target)
        return called

    def _resolve_local_call(self, name: str) -> str | None:
        short = name.rsplit(".", 1)[-1]
        candidates = self.short_functions.get(short, [])
        return candidates[0] if len(candidates) == 1 else None

    def _eval_function(
        self,
        name: str,
        actual_args: list[ast.AST],
        actual_keywords: list[ast.keyword],
        stack: list[str],
        caller_objects: dict[str, str],
        caller_values: dict[str, Value],
        caller_aliases: dict[str, str],
        bound_self_id: str = "",
        call_context: str = "global",
    ) -> EvalResult:
        if name not in self.functions or name in stack or len(stack) >= 12:
            return EvalResult()
        self.reached_functions.add(name)
        model = self.functions[name]
        frame = Frame(
            model,
            values=copy.deepcopy(self.file_global_values.get(model.file, {})),
            context=call_context,
        )
        argument_offset = 0
        if bound_self_id and model.params:
            frame.objects[model.params[0]] = bound_self_id
            argument_offset = 1
        for index, param in enumerate(model.params[argument_offset:]):
            node = actual_args[index] if index < len(actual_args) else next(
                (item.value for item in actual_keywords if item.arg == param), None
            )
            if node is not None:
                caller_frame = Frame(model, caller_objects, caller_values, call_context)
                frame.values[param] = self._resolve_frame_value(node, caller_frame, caller_aliases)
                object_id = self._reference_for_expr(node, caller_frame)
                if object_id:
                    frame.objects[param] = object_id
        returned = self._eval_statements(model.body, frame, stack + [name])
        return returned or EvalResult()

    def _eval_statements(self, statements: list[ast.stmt], frame: Frame, stack: list[str]) -> EvalResult | None:
        for statement in statements:
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                value_node = statement.value
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                direct_name = targets[0].id if len(targets) == 1 and isinstance(targets[0], ast.Name) else ""
                direct_field = targets[0].attr if len(targets) == 1 and isinstance(targets[0], ast.Attribute) else ""
                temporary = direct_name or (f"__field_{direct_field}_{getattr(statement, 'lineno', 0)}" if direct_field else "")
                evaluated = self._process_expression(value_node, frame, stack, temporary)
                value = evaluated.value if evaluated.value.known or evaluated.value.source != "unknown" else self._resolve_frame_value(value_node, frame)
                reference = evaluated.object_id or self._reference_for_expr(value_node, frame)
                for target_node in targets:
                    self._assign_target(target_node, value, reference, frame)
                if temporary.startswith("__field_"):
                    frame.objects.pop(temporary, None)
                    frame.values.pop(temporary, None)
            elif isinstance(statement, ast.AugAssign):
                self._process_expression(statement.value, frame, stack)
                if isinstance(statement.target, ast.Name):
                    frame.values[statement.target.id] = self._resolve_frame_value(statement.value, frame)
            elif isinstance(statement, ast.Expr):
                self._process_expression(statement.value, frame, stack)
            elif isinstance(statement, ast.Return):
                if statement.value is None:
                    return EvalResult()
                temporary = f"__return_{getattr(statement, 'lineno', 0)}"
                evaluated = self._process_expression(statement.value, frame, stack, temporary)
                reference = evaluated.object_id or self._reference_for_expr(statement.value, frame) or frame.objects.get(temporary, "")
                value = evaluated.value if evaluated.value.known or evaluated.value.source != "unknown" else self._resolve_frame_value(statement.value, frame)
                return EvalResult(reference, value)
            elif isinstance(statement, ast.If):
                self._process_expression(statement.test, frame, stack)
                before_objects, before_values = copy.deepcopy(frame.objects), copy.deepcopy(frame.values)
                body_return = self._eval_statements(statement.body, frame, stack)
                body_objects, body_values = copy.deepcopy(frame.objects), copy.deepcopy(frame.values)
                frame.objects, frame.values = copy.deepcopy(before_objects), copy.deepcopy(before_values)
                else_return = self._eval_statements(statement.orelse, frame, stack)
                # Keep aliases common to both paths; object states themselves are global and findings are path-specific.
                frame.objects = {k: v for k, v in body_objects.items() if frame.objects.get(k) == v}
                frame.values = {k: v for k, v in body_values.items() if k in frame.values and frame.values[k] == v}
                if body_return and else_return and body_return == else_return:
                    return body_return
            elif isinstance(statement, (ast.For, ast.While, ast.With, ast.Try)):
                if isinstance(statement, ast.For):
                    self._process_expression(statement.iter, frame, stack)
                elif isinstance(statement, ast.While):
                    self._process_expression(statement.test, frame, stack)
                elif isinstance(statement, ast.With):
                    for item in statement.items:
                        self._process_expression(item.context_expr, frame, stack)
                bodies = [getattr(statement, "body", [])]
                if isinstance(statement, ast.Try):
                    bodies.extend(handler.body for handler in statement.handlers)
                    bodies.append(statement.finalbody)
                for body in bodies:
                    returned = self._eval_statements(body, frame, stack)
                    if returned:
                        return returned
        return None

    def _process_expression(
        self, node: ast.AST | None, frame: Frame, stack: list[str], bind_target: str = "",
    ) -> EvalResult:
        if node is None:
            return EvalResult()
        if isinstance(node, ast.Call):
            for argument in node.args:
                self._process_expression(argument, frame, stack)
            for keyword in node.keywords:
                self._process_expression(keyword.value, frame, stack)
            return self._process_call(node, frame, stack, bind_target)
        if isinstance(node, ast.NamedExpr):
            evaluated = self._process_expression(node.value, frame, stack, node.target.id if isinstance(node.target, ast.Name) else "")
            self._assign_target(node.target, evaluated.value, evaluated.object_id, frame)
            return evaluated
        for child in ast.iter_child_nodes(node):
            self._process_expression(child, frame, stack)
        return EvalResult(value=self._resolve_frame_value(node, frame))

    def _assign_target(self, target: ast.AST, value: Value, reference: str, frame: Frame) -> None:
        if isinstance(target, ast.Name):
            frame.values[target.id] = value
            if reference:
                frame.objects[target.id] = reference
            else:
                frame.objects.pop(target.id, None)
            return
        if isinstance(target, ast.Attribute):
            owner_id = self._reference_for_expr(target.value, frame)
            if owner_id:
                field_key = (owner_id, target.attr)
                self.field_values[field_key] = value
                assignment = self._cpg_field_assignment_for(target, frame)
                field_access = self._cpg_field_access_for(target, frame)
                cpg_node = assignment or field_access
                if cpg_node:
                    node_id = str(cpg_node.get("id", ""))
                    self.cpg_field_definition_nodes.add(node_id)
                    self.cpg_field_definitions[field_key] = [{
                        "id": node_id,
                        "code": cpg_node.get("code", ast.unparse(target)),
                        "caller": cpg_node.get("caller", ""),
                        "line": cpg_node.get("line", getattr(target, "lineno", 0)),
                        "valueSource": value.source,
                    }]
                if reference:
                    self.field_objects[field_key] = reference
                else:
                    self.field_objects.pop(field_key, None)
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._assign_target(item, Value(source="destructured-value"), "", frame)

    def _process_call(self, call: ast.Call, frame: Frame, stack: list[str], bind_target: str = "") -> EvalResult:
        api = _call_name(call, frame.function.aliases)
        method = api.rsplit(".", 1)[-1]
        if self.cpg_facts and not self._cpg_call_for(call, frame):
            self.cpg_unmatched_call_count += 1
            return EvalResult()
        receiver_id = self._receiver_reference(call, frame)
        if receiver_id in self.heap_objects:
            class_name = self.heap_objects[receiver_id].class_name
            local_method = self.class_methods.get(class_name, {}).get(method)
            if local_method:
                context = f"{frame.context}>{frame.function.qualified}:{getattr(call, 'lineno', 0)}:{method}"
                returned = self._eval_function(
                    local_method, list(call.args), list(call.keywords), stack,
                    frame.objects, frame.values, frame.function.aliases, receiver_id, context,
                )
                if bind_target:
                    self._bind_eval_result(bind_target, returned, frame)
                return returned
        local = None
        if receiver_id not in self.objects:
            local = self._resolve_local_call_for(call, frame) or self._resolve_local_call(api)
        if local:
            context = f"{frame.context}>{frame.function.qualified}:{getattr(call, 'lineno', 0)}:{method}"
            returned = self._eval_function(
                local, list(call.args), list(call.keywords), stack,
                frame.objects, frame.values, frame.function.aliases, call_context=context,
            )
            if bind_target:
                self._bind_eval_result(bind_target, returned, frame)
            return returned
        constructor = method if method in self.class_methods else ""
        if constructor:
            heap_id = f"heap:{frame.function.qualified}:{getattr(call, 'lineno', 0)}:{frame.context}:{bind_target or constructor}"
            self.heap_objects[heap_id] = HeapObject(
                heap_id, constructor, frame.function.file, getattr(call, "lineno", 0),
            )
            if bind_target:
                frame.objects[bind_target] = heap_id
            initializer = self.class_methods[constructor].get("__init__")
            if initializer:
                self._eval_function(
                    initializer, list(call.args), list(call.keywords), stack,
                    frame.objects, frame.values, frame.function.aliases, heap_id, heap_id,
                )
            return EvalResult(heap_id, Value(source=f"instance:{constructor}", known=True))
        object_id = receiver_id
        if not object_id and isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Call):
            chained_target = f"__chain_{getattr(call, 'lineno', 0)}_{getattr(call, 'col_offset', 0)}"
            self._process_call(call.func.value, frame, stack, bind_target=chained_target)
            object_id = frame.objects.get(chained_target, "")

        if not object_id:
            for rule in self._rules_for_file(frame.function.file):
                matched = _match_event_detail(rule, api, method, bind_mode="new", call=call, frame=frame)
                if matched:
                    event, alternative = matched
                    context = self._allocation_context(frame)
                    object_id = f"{frame.function.qualified}:{getattr(call, 'lineno', 0)}:{context}:{bind_target or api}"
                    state = ObjectState(
                        object_id, rule["SPEC"], rule, rule["ORDER"]["start"], frame.function.file,
                        getattr(call, "lineno", 0), frame.function.qualified,
                    )
                    self.objects[object_id] = state
                    if bind_target:
                        frame.objects[bind_target] = object_id
                    self._apply_event(state, event, call, frame, stack, alternative)
                    return EvalResult(object_id, Value(source=f"protocol:{state.spec}", known=True))
        if object_id and object_id in self.objects:
            state = self.objects[object_id]
            if not self._rule_allowed(state.rule, frame.function.file):
                return EvalResult()
            matched = _match_event_detail(state.rule, api, method, bind_mode="instance", call=call, frame=frame)
            if matched:
                event, alternative = matched
                self._apply_event(state, event, call, frame, stack, alternative)
            # Calls such as private_key.public_key() both advance the source
            # object and create a new protocol object bound to the return value.
            if bind_target:
                for rule in self._rules_for_file(frame.function.file):
                    returned_match = _match_event_detail(rule, api, method, bind_mode="return", call=call, frame=frame, source_spec=state.spec)
                    if returned_match:
                        return_event, return_alternative = returned_match
                        context = self._allocation_context(frame)
                        returned_id = f"{frame.function.qualified}:{getattr(call, 'lineno', 0)}:{context}:{bind_target}:{rule['ID']}"
                        returned = ObjectState(
                            returned_id, rule["SPEC"], rule, rule["ORDER"]["start"],
                            frame.function.file, getattr(call, "lineno", 0), frame.function.qualified,
                        )
                        self.objects[returned_id] = returned
                        frame.objects[bind_target] = returned_id
                        self._apply_event(returned, return_event, call, frame, stack, return_alternative)
                        return EvalResult(returned_id, Value(source=f"protocol:{returned.spec}", known=True))
            if not matched and method in {
                "finalize", "final", "crypt_final", "update", "digest", "verify",
                "encrypt", "decrypt", "sign", "finish", "reset",
            }:
                self._finding(
                    state, call, api, "INTER" if len(stack) > 1 else "INTRA", "UNSUPPORTED",
                    "HIGH", "密码对象调用了不受支持的生命周期方法",
                    f"{state.spec}规则未定义方法{method}", f"方法={method}",
                    "只能调用该密码API真实支持且在EVENTS中声明的方法", stack, frame.function.file,
                )
        return EvalResult()

    def _bind_eval_result(self, target: str, returned: EvalResult, frame: Frame) -> None:
        if returned.object_id:
            frame.objects[target] = returned.object_id
            self.return_object_propagation_count += 1
        if returned.value.known or returned.value.source != "unknown":
            frame.values[target] = returned.value

    def _resolve_local_call_for(self, call: ast.Call, frame: Frame) -> str | None:
        cpg_call = self._cpg_call_for(call, frame)
        if not cpg_call:
            return None
        callees = self.cpg_callees_by_call.get(str(cpg_call.get("id", "")), [])
        method = _call_name(call, frame.function.aliases).rsplit(".", 1)[-1]
        candidates = self.short_functions.get(method, [])
        if len(candidates) <= 1:
            if candidates and callees:
                self.callgraph_dispatch_count += 1
            return candidates[0] if candidates else None
        for candidate in candidates:
            model = self.functions[candidate]
            if any(callee.endswith(f".{model.name}") or callee.endswith(f"::{model.name}") for callee in callees):
                self.callgraph_dispatch_count += 1
                return candidate
        return None

    def _reference_for_expr(self, node: ast.AST | None, frame: Frame) -> str:
        if isinstance(node, ast.Name):
            return frame.objects.get(node.id, "")
        if isinstance(node, ast.Attribute):
            owner_id = self._reference_for_expr(node.value, frame)
            if owner_id:
                return self.field_objects.get((owner_id, node.attr), "")
        return ""

    def _receiver_reference(self, call: ast.Call, frame: Frame) -> str:
        if isinstance(call.func, ast.Attribute):
            return self._reference_for_expr(call.func.value, frame)
        return ""

    def _allocation_context(self, frame: Frame) -> str:
        if frame.function.owner_class and frame.function.params:
            self_id = frame.objects.get(frame.function.params[0], "")
            if self_id in self.heap_objects:
                return self_id
        return frame.context or "global"

    def _cpg_call_for(self, call: ast.Call, frame: Frame) -> dict[str, Any] | None:
        if not self.cpg_facts:
            return None
        line = int(getattr(call, "lineno", 0) or 0)
        method = _call_name(call, frame.function.aliases).rsplit(".", 1)[-1]
        candidates = [item for item in self.cpg_calls_by_line.get(line, []) if item.get("name") == method]
        if not candidates:
            return None
        expected_file = frame.function.file.replace("\\", "/").lower()
        file_scoped = [
            item for item in candidates
            if str(item.get("file", "")).replace("\\", "/").lower().endswith(expected_file)
        ]
        if file_scoped:
            candidates = file_scoped
        if frame.function.name != "<module>":
            suffix = f".{frame.function.name}"
            scoped = [item for item in candidates if str(item.get("caller", "")).endswith(suffix)]
            if scoped:
                candidates = scoped
        return candidates[0]

    @staticmethod
    def _normalized_cpg_code(code: str) -> str:
        return re.sub(r"\s+", "", code or "")

    def _scope_cpg_nodes(self, candidates: list[dict[str, Any]], frame: Frame) -> list[dict[str, Any]]:
        expected_file = frame.function.file.replace("\\", "/").lower()
        file_scoped = [
            item for item in candidates
            if item.get("file") and str(item.get("file", "")).replace("\\", "/").lower().endswith(expected_file)
        ]
        if file_scoped:
            candidates = file_scoped
        suffix = "<module>" if frame.function.name == "<module>" else f".{frame.function.name}"
        caller_scoped = [item for item in candidates if str(item.get("caller", "")).endswith(suffix)]
        return caller_scoped or candidates

    def _cpg_field_access_for(self, node: ast.Attribute, frame: Frame) -> dict[str, Any] | None:
        line = int(getattr(node, "lineno", 0) or 0)
        expected = self._normalized_cpg_code(ast.unparse(node))
        candidates = [
            item for item in self.cpg_calls_by_line.get(line, [])
            if item.get("name") == "<operator>.fieldAccess"
            and self._normalized_cpg_code(str(item.get("code", ""))) == expected
        ]
        scoped = self._scope_cpg_nodes(candidates, frame)
        return scoped[0] if scoped else None

    def _cpg_field_assignment_for(self, target: ast.Attribute, frame: Frame) -> dict[str, Any] | None:
        line = int(getattr(target, "lineno", 0) or 0)
        expected = self._normalized_cpg_code(ast.unparse(target))
        candidates: list[dict[str, Any]] = []
        for item in self.cpg_calls_by_line.get(line, []):
            if item.get("name") != "<operator>.assignment":
                continue
            arguments = item.get("arguments", [])
            left = next((argument.get("code", "") for argument in arguments if int(argument.get("index", 0)) == 1), "")
            if self._normalized_cpg_code(str(left)) == expected:
                candidates.append(item)
        scoped = self._scope_cpg_nodes(candidates, frame)
        return scoped[0] if scoped else None

    def _cpg_graph_evidence(self, call: ast.Call, frame: Frame) -> list[str]:
        cpg_call = self._cpg_call_for(call, frame)
        if not cpg_call:
            return []
        node_id = str(cpg_call.get("id", ""))
        evidence = [
            f"CPG-CALL node={node_id}, caller={cpg_call.get('caller', '')}, code={cpg_call.get('code', '')}"
        ]
        for edge in self.cpg_cfg_in.get(node_id, [])[:2]:
            evidence.append(
                f"CPG-CFG {edge.get('source')} -> {node_id}: {edge.get('sourceCode', '')} -> {edge.get('targetCode', '')}"
            )
        for edge in self.cpg_ddg_in.get(node_id, [])[:3]:
            evidence.append(
                f"CPG-DDG {edge.get('source')} -[{edge.get('variable', '')}]-> {node_id}: {edge.get('sourceCode', '')}"
            )
        return evidence

    def _cfg_reachable(self, source_id: str, target_id: str, maximum: int = 4096) -> bool:
        """Return whether Joern's intraprocedural CFG contains a path between two calls."""
        if not source_id or not target_id:
            return False
        if source_id == target_id:
            return True
        queue = [source_id]
        visited: set[str] = set()
        while queue and len(visited) < maximum:
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            for successor in self.cpg_cfg_out.get(current, []):
                if successor == target_id:
                    return True
                if successor and successor not in visited:
                    queue.append(successor)
        return False

    def _cpg_ddg_trace(self, call: ast.Call, frame: Frame, maximum: int = 24) -> list[str]:
        cpg_call = self._cpg_call_for(call, frame)
        if not cpg_call:
            return []
        queue = [str(cpg_call.get("id", ""))]
        visited: set[str] = set()
        trace: list[str] = []
        while queue and len(visited) < maximum:
            target = queue.pop(0)
            if target in visited:
                continue
            visited.add(target)
            for edge in self.cpg_ddg_in.get(target, []):
                source_id = str(edge.get("source", ""))
                source_code = str(edge.get("sourceCode", "")).strip()
                variable = str(edge.get("variable", "")).strip()
                rendered = source_code or variable
                if rendered and rendered not in trace:
                    trace.append(rendered)
                if source_id and source_id not in visited:
                    queue.append(source_id)
        return trace

    def _resolve_frame_value(
        self, node: ast.AST | None, frame: Frame, aliases: dict[str, str] | None = None,
    ) -> Value:
        active_aliases = aliases if aliases is not None else frame.function.aliases
        if isinstance(node, ast.Attribute):
            owner_id = self._reference_for_expr(node.value, frame)
            if owner_id:
                value = self.field_values.get((owner_id, node.attr))
                if value is not None:
                    self.field_sensitive_read_count += 1
                    cpg_use = self._cpg_field_access_for(node, frame)
                    definitions = self.cpg_field_definitions.get((owner_id, node.attr), [])
                    if cpg_use and definitions:
                        use_id = str(cpg_use.get("id", ""))
                        self.cpg_field_use_nodes.add(use_id)
                        evidence: list[str] = []
                        for definition in definitions:
                            definition_id = str(definition.get("id", ""))
                            self.cpg_field_def_use_edges.add((definition_id, use_id, owner_id, node.attr))
                            evidence.append(
                                f"def#{definition_id}@{definition.get('line', 0)} "
                                f"{definition.get('code', '')} -> use#{use_id}@{getattr(node, 'lineno', 0)} {ast.unparse(node)}"
                            )
                        refined = copy.copy(value)
                        refined.source = f"{value.source} <- CPG-FIELD-DEFUSE({'; '.join(evidence)})"
                        return refined
                    return value
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "encode":
            raw = self._resolve_frame_value(node.func.value, frame, active_aliases)
            if isinstance(raw.value, str):
                source = ast.unparse(node) if hasattr(ast, "unparse") else raw.source
                return Value(raw.value.encode(), source, raw.hardcoded, False, False, True)
        return _resolve_value(node, frame.values, active_aliases)

    def _apply_event(self, obj: ObjectState, event: str, call: ast.Call, frame: Frame, stack: list[str], alternative: dict[str, Any] | None = None) -> None:
        scope = "INTER" if frame.function.qualified != obj.created_function or len(stack) > 1 else "INTRA"
        cpg_call = self._cpg_call_for(call, frame)
        graph_evidence = self._cpg_graph_evidence(call, frame)
        if graph_evidence:
            self.cpg_backed_event_count += 1
            obj.history.extend(graph_evidence)
        if cpg_call:
            current_id = str(cpg_call.get("id", ""))
            current_caller = str(cpg_call.get("caller", ""))
            if (
                obj.last_cpg_call_id
                and obj.last_cpg_caller == current_caller
                and self._cfg_reachable(obj.last_cpg_call_id, current_id)
            ):
                self.cfg_validated_transition_count += 1
                obj.history.append(f"CPG-CFG-PATH {obj.last_cpg_call_id} -> {current_id}")
            obj.last_cpg_call_id = current_id
            obj.last_cpg_caller = current_caller
        transitions = obj.rule["ORDER"]["transitions"]
        next_state = next((to_state for from_state, name, to_state in transitions if from_state == obj.state and name == event), None)
        api = _call_name(call, frame.function.aliases)
        obj.bindings.setdefault("this", obj.object_id)
        self._capture_event_bindings(obj, alternative or {}, call, frame)
        if next_state is None:
            self._finding(
                obj, call, api, scope, "ORDER", "HIGH", "密码API调用顺序不符合协议",
                f"对象处于{obj.state}状态时不允许调用事件{event}",
                f"当前状态={obj.state}, 事件={event}", _expected_events(obj), stack, frame.function.file,
            )
            return
        else:
            next_state = (alternative or {}).get("targetState", next_state)
            obj.state = next_state
            obj.history.append(f"{frame.function.file}:{getattr(call, 'lineno', 0)} {event} -> {next_state}")
        constraints_satisfied = True
        for constraint in obj.rule.get("CONSTRAINTS", []):
            if constraint.get("event") == event:
                constraints_satisfied = self._check_constraint(obj, constraint, call, frame, scope, stack) and constraints_satisfied
        requires_satisfied = self._check_requires(obj, event, next_state, call, frame, scope, stack)
        self._apply_predicate_effects("ENSURES", obj, event, next_state, call, frame, scope, stack,
                                      constraints_satisfied and requires_satisfied)
        self._apply_predicate_effects("NEGATES", obj, event, next_state, call, frame, scope, stack)

    def _check_constraint(self, obj: ObjectState, constraint: dict[str, Any], call: ast.Call, frame: Frame, scope: str, stack: list[str]) -> bool:
        if constraint.get("when") and not _event_condition(constraint["when"], call, frame):
            return True
        kind = constraint["kind"]
        index = int(constraint.get("argument", -1))
        keyword = constraint.get("keyword")
        node = call.args[index] if 0 <= index < len(call.args) else None
        if keyword:
            keyword_node = next((item.value for item in call.keywords if item.arg == keyword), None)
            node = keyword_node if keyword_node is not None else node
        if node is None and constraint.get("allowMissing", False):
            return True
        value = self._resolve_frame_value(node, frame) if node is not None else Value()
        if "CPG-FIELD-DEFUSE(" in value.source:
            field_evidence = value.source[value.source.index("CPG-FIELD-DEFUSE("):]
            rendered = f"CPG字段def-use {field_evidence}"
            if rendered not in obj.history:
                obj.history.append(rendered)
        argument_source = value.source
        if node is not None and not value.known:
            ddg_trace = self._cpg_ddg_trace(call, frame)
            if ddg_trace:
                self.ddg_value_refinement_count += 1
                value = copy.copy(value)
                value.source = f"{value.source} <- CPG-DDG({'; '.join(ddg_trace[:8])})"
        violation = False
        proven = True
        actual = value.source
        expected = constraint.get("message", "满足协议约束")
        if kind == "argumentLength":
            proven = value.byte_length is not None
            if proven:
                violation = value.byte_length not in constraint.get("allowed", [])
                actual = f"长度={value.byte_length}, 来源={value.source}"
        elif kind == "argumentMinLength":
            proven = value.byte_length is not None
            if proven:
                violation = value.byte_length < int(constraint.get("minimum", 0))
                actual = f"长度={value.byte_length}, 来源={value.source}"
        elif kind == "argumentMaxLength":
            proven = value.byte_length is not None
            if proven:
                violation = value.byte_length > int(constraint.get("maximum", 0))
                actual = f"长度={value.byte_length}, 来源={value.source}"
        elif kind == "argumentMin":
            proven = isinstance(value.value, (int, float))
            if proven:
                violation = value.value < constraint.get("minimum", 0)
                actual = f"值={value.value}, 来源={value.source}"
        elif kind == "argumentMax":
            proven = isinstance(value.value, (int, float))
            if proven:
                violation = value.value > constraint.get("maximum", 0)
                actual = f"值={value.value}, 来源={value.source}"
        elif kind == "passwordInput":
            # Follow only transparent conversions. A password-derived KDF result
            # is not the original plaintext password.
            current = node
            while isinstance(current, ast.Call):
                method = _call_name(current, frame.function.aliases)
                if isinstance(current.func, ast.Attribute) and current.func.attr == "encode":
                    current = current.func.value
                elif method.endswith(".bytes_to_list") and current.args:
                    current = current.args[0]
                else:
                    break
            label = current.id if isinstance(current, ast.Name) else current.attr if isinstance(current, ast.Attribute) else ""
            violation = label.lower() in constraint["identifiers"]
            actual = label
        elif kind == "digestNameForbidden":
            proven = isinstance(value.value, str)
            violation = proven and value.value.lower().replace("-", "") in constraint["values"]
            actual = str(value.value) if proven else value.source
        elif kind == "argumentAllowed":
            allowed = constraint.get("allowed", [])
            proven = value.known or value.source in allowed
            if proven:
                violation = value.value not in allowed and value.source not in allowed
                actual = f"值={value.value!r}, 来源={value.source}"
        elif kind == "argumentSourceAllowedContains":
            allowed = constraint.get("values", [])
            denied = constraint.get("disallowed", [])
            allowed_match = any(item.lower() in argument_source.lower() for item in allowed)
            denied_match = any(item.lower() in argument_source.lower() for item in denied)
            proven = allowed_match or denied_match
            violation = denied_match or (value.known and not allowed_match)
            actual = f"表达式={value.source}"
        elif kind == "argumentPresent":
            violation = node is None
            actual = "未提供" if node is None else value.source
        elif kind == "argumentNotNone":
            violation = node is None or (value.known and value.value is None and not value.source.startswith(("protocol:", "instance:")))
            actual = "None/未提供" if violation else value.source
        elif kind == "secureSource":
            proven = value.secure_random
            violation = value.hardcoded or value.weak_random
            actual = f"来源={value.source}"
        elif kind == "argumentNotContains":
            violation = any(item.lower() in value.source.lower() for item in constraint.get("values", []))
            proven = value.known or violation
        elif kind == "argumentContains":
            violation = not any(item.lower() in value.source.lower() for item in constraint.get("values", []))
            proven = not violation
        elif kind == "apiForbiddenContains":
            api_name = _call_name(call, frame.function.aliases)
            violation = any(item.lower() in api_name.lower() for item in constraint.get("values", []))
            actual = api_name
        elif kind == "reviewUsage":
            self._finding(obj, call, _call_name(call, frame.function.aliases), scope,
                          "REVIEW", "MEDIUM", "需核验底层密码原语用途", constraint["message"],
                          actual, "核实业务明文是否直接作为分组输入", stack,
                          frame.function.file, constraint.get("basis"))
            return True
        elif kind == "forbidden":
            violation = True
            actual = _call_name(call, frame.function.aliases)
        elif kind == "nonReuse":
            marker = repr(value.value) if value.value is not None else value.source
            bucket = obj.seen_values.setdefault(f"{constraint['event']}:{index}", set())
            proven = value.known or value.secure_random
            violation = marker in bucket and marker not in {"", "unknown"}
            bucket.add(marker)
            actual = marker
        elif kind == "pairNonReuse":
            parts: list[str] = []
            refs = constraint.get("argumentRefs") or [{"argument": item} for item in constraint.get("arguments", [])]
            for ref in refs:
                item_index = int(ref.get("argument", -1))
                item_node = call.args[item_index] if 0 <= item_index < len(call.args) else None
                item_keyword = ref.get("keyword")
                if item_keyword:
                    keyword_node = next((item.value for item in call.keywords if item.arg == item_keyword), None)
                    item_node = keyword_node if keyword_node is not None else item_node
                item_value = self._resolve_frame_value(item_node, frame)
                parts.append(repr(item_value.value) if item_value.value is not None else item_value.source)
            marker = "|".join(parts)
            bucket = self.global_seen_values.setdefault(f"{obj.rule['ID']}:{constraint['event']}", set())
            violation = marker in bucket and marker not in {"", "unknown|unknown"}
            bucket.add(marker)
            actual = marker
        elif kind == "totalArgumentMaxLength":
            proven = value.byte_length is not None
            if proven:
                counter = constraint.get("counter", f"{constraint['event']}:{index}")
                total = obj.counters.get(counter, 0) + value.byte_length
                obj.counters[counter] = total
                violation = total > int(constraint.get("maximum", 0))
                actual = f"累计长度={total}字节, 本次={value.byte_length}字节, 来源={value.source}"
        if not violation and not proven and obj.rule.get("POLICY", "WHITELIST").upper() == "WHITELIST" and not constraint.get("allowUnknown", False):
            self._finding(
                obj, call, _call_name(call, frame.function.aliases), scope, "UNPROVEN",
                constraint.get("unknownSeverity", "MEDIUM"), "无法证明密码参数符合白名单",
                constraint.get("unknownMessage", constraint.get("message", "参数无法静态证明符合白名单")),
                f"无法解析或证明: {actual}", expected, stack, frame.function.file,
                constraint.get("basis", obj.rule.get("SOURCE", {})),
            )
            return False
        if violation:
            self._finding(
                obj, call, _call_name(call, frame.function.aliases), scope, "CONSTRAINT",
                constraint.get("severity", "HIGH"), "密码API参数违反协议约束",
                constraint.get("message", "参数约束不满足"), actual, expected, stack,
                frame.function.file, constraint.get("basis", obj.rule.get("SOURCE", {})),
            )
            if constraint.get("equivalentAstRule"):
                self.findings[-1]["equivalentAstRule"] = constraint["equivalentAstRule"]
            return False
        return True

    def _capture_event_bindings(self, obj: ObjectState, alternative: dict[str, Any], call: ast.Call, frame: Frame) -> None:
        for name, reference in alternative.get("binds", {}).items():
            token, resolved = self._resolve_predicate_argument(reference, obj, call, frame)
            if resolved:
                obj.bindings[name] = token

    def _resolve_predicate_argument(
        self, reference: Any, obj: ObjectState, call: ast.Call, frame: Frame,
    ) -> tuple[str, bool]:
        if isinstance(reference, str):
            if reference == "this":
                return obj.object_id, True
            if reference == "*":
                return "*", True
            name = reference[1:] if reference.startswith("$") else reference
            if name in obj.bindings:
                return obj.bindings[name], True
            return reference, False
        if not isinstance(reference, dict):
            return repr(reference), True
        if reference.get("this"):
            return obj.object_id, True
        if "constant" in reference:
            return f"constant:{reference['constant']!r}", True
        if "binding" in reference:
            name = str(reference["binding"])
            return (obj.bindings[name], True) if name in obj.bindings else (name, False)
        index = int(reference.get("argument", -1))
        node = call.args[index] if 0 <= index < len(call.args) else None
        keyword = reference.get("keyword")
        if keyword:
            keyword_node = next((item.value for item in call.keywords if item.arg == keyword), None)
            node = keyword_node if keyword_node is not None else node
        if isinstance(node, ast.Name) and node.id in frame.objects:
            return frame.objects[node.id], True
        if node is None:
            return "missing", False
        value = self._resolve_frame_value(node, frame)
        if value.known:
            return f"value:{value.value!r}", True
        if value.secure_random and value.source:
            return f"source:{value.source}", True
        return value.source or "unknown", False

    def _predicate_applies(self, spec: dict[str, Any], event: str, next_state: str, obj: ObjectState) -> bool:
        trigger = spec.get("after", spec.get("event"))
        if trigger is not None:
            triggers = [trigger] if isinstance(trigger, str) else list(trigger)
            return event in triggers
        states = spec.get("state")
        if states is not None:
            selected = [states] if isinstance(states, str) else list(states)
            return next_state in selected
        return next_state in obj.rule["ORDER"].get("accepting", [])

    def _predicate_arguments(
        self, spec: dict[str, Any], obj: ObjectState, call: ast.Call, frame: Frame,
    ) -> tuple[tuple[str, ...], bool]:
        values: list[str] = []
        resolved = True
        for reference in spec.get("arguments", ["this"]):
            token, known = self._resolve_predicate_argument(reference, obj, call, frame)
            values.append(token)
            resolved = resolved and known
        return tuple(values), resolved

    def _matching_predicate_keys(self, name: str, arguments: tuple[str, ...]) -> list[tuple[str, tuple[str, ...]]]:
        matches: list[tuple[str, tuple[str, ...]]] = []
        for key_name, key_arguments in self.predicates:
            if key_name != name or len(key_arguments) != len(arguments):
                continue
            if all(expected == "*" or expected == actual for expected, actual in zip(arguments, key_arguments)):
                matches.append((key_name, key_arguments))
        return matches

    def _check_requires(
        self, obj: ObjectState, event: str, next_state: str, call: ast.Call, frame: Frame,
        scope: str, stack: list[str],
    ) -> bool:
        satisfied = True
        for spec in obj.rule.get("REQUIRES", []):
            if not isinstance(spec, dict) or not self._predicate_applies(spec, event, next_state, obj):
                continue
            if spec.get("when") and not _event_condition(spec["when"], call, frame):
                continue
            name = str(spec.get("predicate", ""))
            arguments, resolved = self._predicate_arguments(spec, obj, call, frame)
            rendered = f"{name}({', '.join(arguments)})"
            if not name or not resolved:
                self.requires_unsatisfied_count += 1
                satisfied = False
                self._finding(
                    obj, call, _call_name(call, frame.function.aliases), scope, "REQUIRES-UNPROVEN",
                    spec.get("unknownSeverity", "MEDIUM"), "无法证明CrySL前置谓词成立",
                    spec.get("message", f"无法解析REQUIRES谓词{rendered}的参数绑定"),
                    rendered, "调用前必须能解析并证明所需谓词", stack, frame.function.file,
                    spec.get("basis", obj.rule.get("SOURCE", {})),
                )
                continue
            matches = self._matching_predicate_keys(name, arguments)
            if not matches:
                self.requires_unsatisfied_count += 1
                satisfied = False
                negated = (name, arguments) in self.negated_predicates
                self._finding(
                    obj, call, _call_name(call, frame.function.aliases), scope, "REQUIRES",
                    spec.get("severity", "HIGH"), "CrySL前置谓词不满足",
                    spec.get("message", f"调用需要谓词{rendered}"),
                    "所需谓词已被NEGATES撤销" if negated else "没有找到先前ENSURES产生的有效谓词",
                    f"调用前必须存在有效谓词{rendered}", stack, frame.function.file,
                    spec.get("basis", obj.rule.get("SOURCE", {})),
                )
            else:
                self.requires_satisfied_count += 1
                fact = self.predicates[matches[0]]
                obj.history.append(f"requires {rendered} <- {fact.file}:{fact.line} {fact.producer}")
        return satisfied

    def _apply_predicate_effects(
        self, section: str, obj: ObjectState, event: str, next_state: str, call: ast.Call,
        frame: Frame, scope: str, stack: list[str], validated: bool = True,
    ) -> None:
        for spec in obj.rule.get(section, []):
            # Presence is independent of key quality (e.g. a fixed IV is still present).
            if not validated and not (isinstance(spec, dict) and spec.get("when", {}).get("provided")):
                continue
            if not isinstance(spec, dict) or not self._predicate_applies(spec, event, next_state, obj):
                continue
            if spec.get("when") and not _event_condition(spec["when"], call, frame):
                continue
            name = str(spec.get("predicate", ""))
            arguments, resolved = self._predicate_arguments(spec, obj, call, frame)
            rendered = f"{name}({', '.join(arguments)})"
            if not name or not resolved:
                self._finding(
                    obj, call, _call_name(call, frame.function.aliases), scope, "PREDICATE-UNPROVEN",
                    spec.get("unknownSeverity", "MEDIUM"), "无法解析CrySL谓词绑定",
                    spec.get("message", f"无法为{section}谓词{rendered}解析全部参数"),
                    rendered, "谓词参数必须能够绑定到对象或静态值", stack, frame.function.file,
                    spec.get("basis", obj.rule.get("SOURCE", {})),
                )
                continue
            fact = PredicateFact(
                name, arguments, obj.rule["ID"], frame.function.file,
                getattr(call, "lineno", 0), event,
            )
            if section == "ENSURES":
                key = (name, arguments)
                if key not in self.predicates:
                    self.predicate_generated_count += 1
                self.predicates[key] = fact
                self.negated_predicates.pop(key, None)
                obj.history.append(f"ensures {rendered}")
            else:
                matches = self._matching_predicate_keys(name, arguments)
                for key in matches:
                    removed = self.predicates.pop(key)
                    self.negated_predicates[key] = removed
                    self.predicate_negated_count += 1
                obj.history.append(f"negates {rendered}")

    def _check_incomplete(self) -> None:
        for obj in self.objects.values():
            order = obj.rule["ORDER"]
            if order.get("reportIncomplete") and obj.state not in order.get("accepting", []):
                self.findings.append({
                    "ruleId": f"{obj.rule['ID']}-INCOMPLETE", "title": "密码API协议未完成", "severity": "MEDIUM",
                    "category": "CPG协议-INTRA", "algorithm": obj.rule["SPEC"], "file": obj.file, "line": obj.line,
                    "column": 0, "api": obj.rule["SPEC"], "message": order.get("incompleteMessages", {}).get(obj.state, f"对象最终停留在{obj.state}状态"),
                    "actual": " -> ".join(obj.history) or obj.state,
                    "expected": "最终状态应属于: " + ", ".join(order.get("accepting", [])),
                    "evidence": obj.history[-1] if obj.history else "对象已创建但协议未完成",
                    "recommendation": "补齐必要调用，或确认对象确实通过返回值/字段交给其他代码继续使用。",
                    "confidence": "MEDIUM-SEMANTIC", "dataFlow": list(obj.history),
                })

    def _finding(self, obj: ObjectState, call: ast.Call, api: str, scope: str, suffix: str, severity: str, title: str, message: str, actual: str, expected: str, stack: list[str], current_file: str, basis: Any = None) -> None:
        self.findings.append({
            "ruleId": f"{obj.rule['ID']}-{suffix}", "title": title, "severity": severity,
            "category": f"CPG协议-{scope}", "algorithm": obj.rule["SPEC"], "file": current_file,
            "line": getattr(call, "lineno", 0), "column": getattr(call, "col_offset", 0), "api": api,
            "message": message, "actual": actual, "expected": expected,
            "evidence": ast.unparse(call) if hasattr(ast, "unparse") else api,
            "recommendation": "按照规则文件中的ORDER、CONSTRAINTS、REQUIRES和ENSURES调整调用。",
            "confidence": "HIGH-CPG-SEMANTIC" if self.cpg_facts else "HIGH-SEMANTIC",
            "dataFlow": [*stack, *obj.history],
            "standardBasis": basis or obj.rule.get("SOURCE", {}),
        })


def _expected_events(obj: ObjectState) -> str:
    events = [name for from_state, name, _ in obj.rule["ORDER"]["transitions"] if from_state == obj.state]
    return "允许的后续事件: " + (", ".join(events) if events else "无")


def _match_event(rule: dict[str, Any], api: str, method: str, bind_mode: str, call: ast.Call | None = None, frame: Frame | None = None, source_spec: str = "") -> str | None:
    matched = _match_event_detail(rule, api, method, bind_mode, call, frame, source_spec)
    return matched[0] if matched else None


def _match_event_detail(
    rule: dict[str, Any], api: str, method: str, bind_mode: str,
    call: ast.Call | None = None, frame: Frame | None = None, source_spec: str = "",
) -> tuple[str, dict[str, Any]] | None:
    for name, alternatives in rule.get("EVENTS", {}).items():
        for alternative in alternatives:
            binding = alternative.get("bind")
            if bind_mode == "new" and binding not in {"return", "call"}:
                continue
            if bind_mode == "return" and binding != "return":
                continue
            if bind_mode == "instance" and binding is not None:
                continue
            if alternative.get("fromSpec") and not re.search(alternative["fromSpec"], source_spec, re.IGNORECASE):
                continue
            if not _event_condition(alternative.get("when"), call, frame):
                continue
            if alternative.get("api") and re.search(alternative["api"], api, re.IGNORECASE):
                return name, alternative
            if alternative.get("method") and re.search(alternative["method"], method, re.IGNORECASE):
                return name, alternative
    return None


def _event_condition(condition: dict[str, Any] | None, call: ast.Call | None, frame: Frame | None) -> bool:
    if not condition:
        return True
    if call is None or frame is None:
        return False
    index = int(condition.get("argument", -1))
    node = call.args[index] if 0 <= index < len(call.args) else None
    keyword = condition.get("keyword")
    if keyword:
        keyword_node = next((item.value for item in call.keywords if item.arg == keyword), None)
        node = keyword_node if keyword_node is not None else node
    if node is None and condition.get("ifMissing", False):
        return True
    value = _resolve_value(node, frame.values, frame.function.aliases) if node is not None else Value()
    if condition.get("provided"):
        return node is not None and not (value.known and value.value is None and value.source == "None")
    allowed = condition.get("allowed", [])
    contains = condition.get("sourceContains", [])
    if allowed and (value.value in allowed or value.source in allowed):
        return True
    if contains and any(item.lower() in value.source.lower() for item in contains):
        return True
    return bool(condition.get("ifUnknown", False) and node is not None and not value.known)


def _aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".")[0]] = item.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for item in node.names:
                aliases[item.asname or item.name] = f"{module}.{item.name}".strip(".")
    return aliases


def _expr_name(node: ast.AST | None, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _expr_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _expr_name(node.func, aliases)
    return ""


def _call_name(call: ast.Call, aliases: dict[str, str]) -> str:
    return _expr_name(call.func, aliases)


def _receiver_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        return call.func.value.id
    return ""


def _resolve_value(node: ast.AST | None, values: dict[str, Value], aliases: dict[str, str]) -> Value:
    if node is None:
        return Value()
    if isinstance(node, ast.Constant):
        return Value(node.value, repr(node.value), True, False, False, True)
    if isinstance(node, ast.Name):
        if node.id in values:
            return values[node.id]
        source = aliases.get(node.id, node.id)
        if source.lower().endswith("sm2_default_id"):
            return Value(b"1234567812345678", source, False, False, False, True)
        return Value(source=source)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
        left, right = _resolve_value(node.left, values, aliases), _resolve_value(node.right, values, aliases)
        if left.hardcoded and right.hardcoded:
            try:
                result = left.value + right.value if isinstance(node.op, ast.Add) else left.value * right.value
                return Value(result, ast.unparse(node), True, False, False, True)
            except (TypeError, ValueError):
                pass
    if isinstance(node, ast.Call):
        api = _call_name(node, aliases).lower()
        source = ast.unparse(node) if hasattr(ast, "unparse") else api
        if api in {"os.urandom", "secrets.token_bytes", "crypto.random.get_random_bytes", "gmssl.rand_bytes"} or api.endswith(".generate_key"):
            length = _resolve_value(node.args[0], values, aliases).value if node.args else None
            return Value(bytes(length) if isinstance(length, int) else None, source, False, True, False, isinstance(length, int))
        if api.endswith(".random_hex"):
            length = _resolve_value(node.args[0], values, aliases).value if node.args else None
            return Value("0" * length if isinstance(length, int) else None, source, False, True, False, isinstance(length, int))
        if api == "bytes" and node.args and isinstance(node.args[0], (ast.GeneratorExp, ast.ListComp)):
            element = _resolve_value(node.args[0].elt, values, aliases)
            if element.weak_random:
                return Value(source=source, weak_random=True)
        if api.startswith("random.") or "numpy.random" in api:
            return Value(None, source, False, False, True, False)
        if api.endswith("bytes.fromhex") and node.args:
            raw = _resolve_value(node.args[0], values, aliases)
            if isinstance(raw.value, str):
                try:
                    return Value(bytes.fromhex(raw.value), source, raw.hardcoded, False, False, True)
                except ValueError:
                    pass
        if api.endswith(".encode") and isinstance(node.func, ast.Attribute):
            raw = _resolve_value(node.func.value, values, aliases)
            if isinstance(raw.value, str):
                return Value(raw.value.encode(), source, raw.hardcoded, False, False, True)
        return Value(source=source)
    return Value(source=ast.unparse(node) if hasattr(ast, "unparse") else "unknown")


def _python_files(root: Path):
    for current, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in EXCLUDED_DIRS]
        for name in files:
            if name.lower().endswith(".py"):
                yield Path(current) / name


def load_semantic_rules(rule_dir: Path | None = None) -> list[dict[str, Any]]:
    directory = rule_dir or Path(__file__).resolve().parent / "rules" / "semantic"
    rules: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.protocol.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        for required in ("ID", "SPEC", "EVENTS", "ORDER", "CONSTRAINTS"):
            if required not in document:
                raise ValueError(f"{path.name}缺少字段{required}")
        document["sourceFile"] = path.name
        document.setdefault("POLICY", "WHITELIST")
        document.setdefault("SOURCE", {
            "type": "OFFICIAL_LIBRARY_DOCUMENTATION",
            "library": document.get("LIBRARY", "unknown"),
            "url": document.get("DOCUMENTATION", ""),
        })
        rules.append(document)
    return rules


def analyze_protocols(project: Path, cpg_facts: dict[str, Any] | None = None,
                      rule_dir: Path | None = None,
                      rules: list[dict[str, Any]] | None = None,
                      file_rule_ids: dict[str, list[str]] | None = None) -> dict[str, Any]:
    return ProtocolProject(project, rules if rules is not None else load_semantic_rules(rule_dir), cpg_facts,
                           file_rule_ids).analyze()
