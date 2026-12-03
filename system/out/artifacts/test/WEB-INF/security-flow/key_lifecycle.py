"""Rule-driven, object-bound lifecycle evidence over Joern control-flow paths."""
from collections import defaultdict, deque


STAGES = ("GENERATE", "USE", "ROTATE", "BACKUP", "RESTORE", "DESTROY")
LABELS = {"GENERATE": "生成或导入", "USE": "使用", "ROTATE": "轮转或轮转配置",
          "BACKUP": "备份", "RESTORE": "恢复", "DESTROY": "销毁或删除安排"}
ACTION_STAGE = {
    "GENERATE_REQUESTED": "GENERATE", "IMPORT_REQUESTED": "GENERATE", "USE": "USE",
    "ROTATE_REQUESTED": "ROTATE", "ROTATION_CONFIGURED": "ROTATE",
    "BACKUP_REQUESTED": "BACKUP", "BACKUP_PERSISTED": "BACKUP", "RESTORE_REQUESTED": "RESTORE",
    "DESTROY_REQUESTED": "DESTROY", "PENDING_DELETION": "DESTROY", "PURGE_REQUESTED": "DESTROY",
}
INACTIVE = {"DISABLED", "PENDING_DELETION", "SOFT_DELETED", "DESTROY_REQUESTED", "PURGE_REQUESTED", "MATERIAL_ABSENT"}
ACTIVE_ACTIONS = {"GENERATE_REQUESTED", "IMPORT_REQUESTED", "ENABLED", "RESTORE_REQUESTED", "RECOVER_REQUESTED"}


class KeyLifecycle:
    def __init__(self, engine, rule, calls, matches):
        self.e, self.rule, self.calls, self.matches = engine, rule, calls, matches
        self.policy = rule.get("LIFECYCLE", {})
        self.receiver_types = {str(i.get("id")): i.get("typeFullName", "")
                               for i in engine.facts.get("identifiers", [])}
        self.selected = {}
        for call in calls:
            for event in rule["KEY_EVENTS"]:
                if not matches(event, call):
                    continue
                # PKCS#11 and other two-pass APIs accept a null output buffer to
                # query its size. That call has not exported any backup material.
                if any(self.known_null(call, self.argument(call, index))
                       for index in event.get("nonNullArguments", [])):
                    continue
                if event.get("clientTypes"):
                    receiver = engine._argument(call, 0)
                    receiver_type = self.receiver_types.get(str(receiver.get("id")), "").replace("::", ".").rstrip("&* ")
                    if not any(receiver_type.endswith(name) for name in event["clientTypes"]):
                        continue
                if event.get("clientFactory"):
                    factory = engine._definition(call, engine._argument(call, 0))
                    if not factory or not matches(event["clientFactory"], factory):
                        continue
                self.selected[str(call["id"])] = (call, event)
                break
        self.output_writers = defaultdict(list)
        self.backups = {}
        self.events = {}
        self.records = []
        self.bindings = rule.get("KEY_BINDINGS", [])
        self.resolving = set()
        self.exported_creations = set()
        for node, (call, event) in self.selected.items():
            if "outputKey" in event:
                slot = self.base(call, self.argument(call, event["outputKey"]))
                if slot:
                    self.output_writers[(self.method(call), slot)].append(node)
        if self.policy.get("knownKeysOnly"):
            self.summarize_factories()

    def summarize_factories(self):
        returns = defaultdict(list)
        for ret in self.e.facts.get("keyReturns", []):
            returns[ret["method"]].append(ret)
        for _ in range(4):
            added = False
            for call in self.calls:
                node = str(call["id"])
                callees = self.e.callees.get(node, [])
                if node in self.selected or len(callees) != 1:
                    continue
                results = []
                for ret in returns.get(callees[0], []):
                    site = {"id": ret["id"], "file": ret["file"], "caller": ret["method"]}
                    key = self.key(site, {"id": ret["expressionId"], "code": ret["expression"]})
                    results.append(key)
                if not results or any(k != results[0] for k in results) or not results[0]:
                    continue
                key = results[0]
                if key[0] != "created" or key[1] not in self.selected:
                    continue
                original = self.selected[key[1]][1]
                if original["state"] not in {"GENERATE_REQUESTED", "IMPORT_REQUESTED"}:
                    continue
                self.selected[node] = (call, {"state": original["state"], "result": True, "summaryApi": self.selected[key[1]][0]["name"]})
                self.exported_creations.add(key[1])
                added = True
            if not added:
                break

    @staticmethod
    def method(call):
        return call.get("file", ""), call.get("caller", "")

    def known_null(self, call, argument, seen=None):
        import re
        text = argument.get("code", "").strip()
        seen = set() if seen is None else seen
        marker = (str(call["id"]), text)
        if marker in seen:
            return False
        seen.add(marker)
        if re.fullmatch(r"(?:\([^()]*\)\s*)*(?:NULL|nullptr|None|0|0[xX]0+)[uUlL]*", text):
            return True
        origin = self.e._definition(call, argument)
        if origin and origin.get("name") == "<operator>.cast":
            return self.known_null(origin, self.e._argument(origin, 2), seen)
        origins = self.e._origins_at(call, text)
        if len(origins) == 1:
            kind, node = next(iter(origins))
            assignment = self.e.call_by_id.get(node)
            if kind == "definition" and assignment:
                return self.known_null(assignment, self.e._argument(assignment, 2), seen)
        return False

    def argument(self, call, selector):
        if isinstance(selector, list):
            return next((value for choice in selector if (value := self.argument(call, choice))), {})
        if isinstance(selector, int):
            return self.e._argument(call, selector)
        if isinstance(selector, str):
            return next((a for a in call.get("arguments", []) if a.get("keyword") == selector), {})
        if isinstance(selector, dict) and "builder" in selector:
            current = self.e._definition(call, self.argument(call, selector.get("argument", 1)))
            seen = set()
            while current and str(current["id"]) not in seen:
                seen.add(str(current["id"]))
                if current["name"] == selector["builder"]:
                    return {**self.argument(current, 1), "_site": current}
                # AWS C++ requests usually call SetKeyId on a previously bound request.
                current = self.e._definition(current, self.argument(current, 0))
        if isinstance(selector, dict) and "index" in selector:
            return self.argument(call, selector.get("keyword", "")) or self.argument(call, selector["index"])
        if isinstance(selector, dict) and "constructor" in selector:
            argument = self.argument(call, selector.get("argument", 1))
            if argument.get("valueCode"):
                argument = {**argument,"code":argument["valueCode"],"id":argument["valueId"]}
            receiver = self.base(call, argument)
            if not receiver:
                return {}
            values = []
            for candidate in self.e.calls_by_method.get(call.get("caller"), []):
                if (self.matches({"api": selector["constructor"]}, candidate)
                        and receiver == self.base(candidate, self.argument(candidate, 0))
                        and self.e._reachable(str(candidate["id"]), str(call["id"]), self.e.cfg)):
                    values.append({**self.argument(candidate, selector.get("valueArgument", 1)), "_site": candidate})
            return values[0] if len(values) == 1 else {}
        if isinstance(selector, dict) and "requestProperty" in selector:
            request = self.base(call, self.argument(call, selector.get("argument", 1)))
            if not request:
                return {}
            queue, seen, values = list(self.e.cfg_back.get(str(call["id"]), [])), set(), []
            while queue:
                node = queue.pop()
                if node in seen:
                    continue
                seen.add(node)
                candidate = self.e.call_by_id.get(node, {})
                if (candidate.get("name") == selector["requestProperty"]
                        and request == self.base(candidate, self.argument(candidate, 0))):
                    values.append({**self.argument(candidate, 1), "_site": candidate})
                    continue
                parents = self.e.cfg_back.get(node, [])
                if not parents:
                    return {}
                queue.extend(parents)
            if len(values) == 1:
                return values[0]
        return {}

    def base(self, call, arg):
        if arg.get("valueCode"):
            arg = {**arg, "code": arg["valueCode"], "id": arg["valueId"]}
        identity = self.e._identity(call, arg)
        if identity and identity[0] == "entry":
            return ("entry", *self.method(call), identity[1])
        return identity

    def client(self, call, event):
        if event.get("clientFromKey"):
            key = self.key(call, self.argument(call, event["key"]))
            return key[1] if key and key[0] == "named" else None
        if event.get("clientFromFactory"):
            factory = self.e._definition(call, self.argument(call, 0))
            if not factory or not self.matches(event["clientFromFactory"], factory):
                return None
            return self.base(factory, self.argument(factory, 0))
        if "client" not in event:
            return ("local",)
        return self.base(call, self.argument(call, event["client"]))

    def nearest_writer(self, call, base):
        candidates = set(self.output_writers.get((self.method(call), base), []))
        candidates.discard(str(call["id"]))
        if not candidates:
            return None
        queue = list(self.e.cfg_back.get(str(call["id"]), []))
        seen, found = set(), set()
        while queue:
            node = queue.pop()
            if node in seen:
                continue
            seen.add(node)
            if node in candidates:
                found.add(node)
                continue
            queue.extend(self.e.cfg_back.get(node, []))
        return next(iter(found)) if len(found) == 1 else None

    def key(self, call, arg, depth=0):
        if not arg or depth > 12:
            return None
        if arg.get("valueCode"):
            arg = {**arg, "code": arg["valueCode"], "id": arg["valueId"]}
        call = arg.get("_site", call)
        definition = self.e._definition(call, arg)
        if definition:
            node = str(definition["id"])
            if node in self.selected:
                source, event = self.selected[node]
                if event.get("result"):
                    return self.identity(source, event)
            for binding in self.bindings:
                if self.matches(binding, definition):
                    key = self.key(definition, self.argument(definition, binding["key"]), depth + 1)
                    if key and key[0] != "named" and "namedWithReceiver" in binding:
                        owner = self.base(definition, self.argument(definition, binding["namedWithReceiver"]))
                        return ("named", owner, key) if owner else None
                    return key
            if definition["name"] == "<operator>.cast":
                return self.key(definition, self.argument(definition, 2), depth + 1)
            # SDK responses expose a key ID/name through fields, subscripts or getters.
            if definition["name"] in self.rule.get("KEY_ACCESSORS", []):
                return self.key(definition, self.argument(definition, 0), depth + 1)
            if definition["name"] == "<operator>.indexAccess":
                field = self.e._argument_code(definition, 2).strip("\"'")
                if field in self.rule.get("KEY_ACCESSORS", []):
                    return self.key(definition, self.argument(definition, 1), depth + 1)
            if definition["name"] == "<operator>.fieldAccess":
                field = self.e._argument_code(definition, 2)
                if field in self.rule.get("KEY_ACCESSORS", []):
                    return self.key(definition, self.argument(definition, 1), depth + 1)
        base = self.base(call, arg)
        writer = self.nearest_writer(call, base) if base else None
        if writer:
            return self.identity(*self.selected[writer])
        return base

    def blob(self, call, arg):
        definition = self.e._definition(call, arg)
        return ("blob", str(definition["id"])) if definition else self.base(call, arg)

    def identity(self, call, event):
        node = str(call["id"])
        if node in self.resolving:
            return None
        self.resolving.add(node)
        try:
            if "restoreBlob" in event:
                token = self.blob(call, self.argument(call, event["restoreBlob"]))
                return self.backups.get(token) or (("created", node) if event.get("allowExternalImport") else None)
            if event.get("result") and "key" not in event and "keyword" not in event:
                return ("created", node)
            if "outputKey" in event:
                return ("created", node)
            if event.get("builder"):
                arg = self.argument(call, {"builder": "keyId", "argument": event.get("key", 1)})
            else:
                arg = self.argument(call, event.get("keyword", event.get("key")))
            key = self.key(call, arg)
            if key and self.rule.get("NAMED_KEYS") and key[0] != "named":
                owner = self.client(call, event)
                return ("named", owner, key) if owner else None
            return key
        finally:
            self.resolving.remove(node)

    def collect(self):
        # Backup blob provenance must be available before restore identities are bound.
        for node, (call, event) in self.selected.items():
            if event["state"] in {"BACKUP_REQUESTED", "BACKUP_EXPORTED"}:
                key = self.identity(call, event)
                if key:
                    token = self.blob(call, self.argument(call, event["outputBlob"])) if "outputBlob" in event else ("blob", node)
                    self.backups[token] = key
        for node, (call, event) in self.selected.items():
            identity = self.identity(call, event)
            client = self.client(call, event)
            if identity and client:
                if "restoreBlob" in event and event.get("allowExternalImport"):
                    token = self.blob(call, self.argument(call, event["restoreBlob"]))
                    if token in self.backups:
                        event = {**event, "state": "RESTORE_REQUESTED"}
                self.events[node] = ((self.method(call), client, identity), event, call)
                self.records.append((node, self.events[node]))
        for node, (call, event) in self.selected.items():
            if event["state"] != "BACKUP_PERSISTED" or "container" not in event:
                continue
            container = self.base(call, self.argument(call, event["container"]))
            for prior, (identity, binding, attachment) in self.events.items():
                if (binding["state"] == "BACKUP_BOUND" and self.method(call) == self.method(attachment)
                        and container and container == self.base(attachment, self.argument(attachment, binding["container"]))
                        and self.e._reachable(prior, node, self.e.cfg)):
                    self.records.append((node, (identity, event, call)))
        self.summarize_operations()

    def summarize_operations(self):
        parameters = {(p.get("method"), p.get("name")): p.get("index")
                      for p in self.e.facts.get("parameters", [])}
        for _ in range(4):
            originals = list(self.records)
            signatures = {(node, identity, event["state"]) for node, (identity, event, _) in originals}
            by_method = defaultdict(list)
            for record in originals:
                by_method[record[1][2].get("caller")].append(record)
            added = False
            for call in self.calls:
                node = str(call["id"])
                callees = self.e.callees.get(node, [])
                if len(callees) != 1:
                    continue
                callee = callees[0]
                for internal, (identity, event, site) in by_method.get(callee, []):
                    _, client, key = identity
                    if key[0] != "entry" or len(key) != 4:
                        continue
                    index = parameters.get((callee, key[-1]))
                    if index is None:
                        continue
                    exits = self.e.exits.get(self.method(site), set())
                    if not self.e.entries.get(self.method(site)) or not exits or any(
                            self.e._path_without_verification({**site, "id": x}, [(site, {})]) for x in exits):
                        continue
                    actual_key = self.key(call, self.argument(call, index))
                    actual_client = client
                    if client[0] == "entry":
                        client_index = parameters.get((callee, client[-1]))
                        actual_client = self.base(call, self.argument(call, client_index))
                    if not actual_key or not actual_client:
                        continue
                    target = (self.method(call), actual_client, actual_key)
                    token = (node, target, event["state"])
                    if token in signatures:
                        continue
                    summary = {**event, "summaryApi": site["name"]}
                    self.records.append((node, (target, summary, call)))
                    signatures.add(token)
                    added = True
            if not added:
                break

    def analyze(self):
        self.collect()
        groups = defaultdict(list)
        for node, (identity, event, call) in self.records:
            groups[identity].append((node, event, call))
        for identity, group in groups.items():
            anchors = [item for item in group if item[1]["state"] in {"GENERATE_REQUESTED", "IMPORT_REQUESTED"}]
            anchors = [a for a in anchors if not any(b[0] != a[0] and self.e._reachable(b[0], a[0], self.e.cfg)
                                                    and not self.e._reachable(a[0], b[0], self.e.cfg) for b in anchors)]
            if not anchors:
                if self.policy.get("knownKeysOnly"):
                    continue
                anchors = [group[0]]
            for node, event, call in anchors:
                if node in self.exported_creations:
                    continue
                if event.get("onlyWhenUsed") and not any(e["state"] == "USE" for _, e, _ in group):
                    continue
                self.trace(identity, node, event, call, group, bool(self.policy) and bool(anchors)
                           and event["state"] in {"GENERATE_REQUESTED", "IMPORT_REQUESTED"})

    def trace(self, identity, origin, origin_event, source, group, assess):
        scoped = defaultdict(list)
        for node, event, call in group:
            scoped[node].append((event, call))
        required = tuple(self.policy.get("required", STAGES))
        initial = ("START", frozenset(), frozenset())
        queue = deque([(origin, initial)])
        seen, exits, observed, invalid, bad_transitions = set(), set(), set(), [], []
        evidence = []
        while queue:
            node, state = queue.popleft()
            if (node, state) in seen:
                continue
            seen.add((node, state))
            if len(seen) > 30000:
                break
            status, stages, details = state
            for event, call in scoped.get(node, []):
                action = event["state"]
                observed.add(action)
                entry = (node, action)
                if entry not in evidence:
                    evidence.append(entry)
                if action == "USE" and status in INACTIVE:
                    invalid.append((call, status))
                allowed = self.policy.get("requiresState", {}).get(action)
                if assess and allowed and status not in allowed:
                    if action != "USE":
                        bad_transitions.append((call, status, action, allowed))
                    continue
                stage = ACTION_STAGE.get(action)
                if stage:
                    stages = stages | {stage}
                if action == "IMPORT_REQUESTED" and status == "MATERIAL_ABSENT" and self.policy.get("reimportRestores"):
                    stages = stages | {"RESTORE"}
                details = details | {action}
                if action == "ROTATION_DISABLED":
                    stages = stages - {"ROTATE"} if "ROTATE_REQUESTED" not in details else stages
                    details = details - {"ROTATION_CONFIGURED"}
                if action == "CANCEL_DELETION":
                    stages = stages - {"DESTROY"}
                    details = details - {"PENDING_DELETION"}
                    status = "DISABLED"
                elif action in ACTIVE_ACTIONS:
                    if status in INACTIVE:
                        stages = stages - {"DESTROY"}
                    status = "ACTIVE"
                elif action in INACTIVE:
                    status = action
                state = (status, frozenset(stages), frozenset(details))
            successors = self.e.cfg.get(node, [])
            if successors:
                queue.extend((n, state) for n in successors)
            else:
                exits.add(state)
        if "IMPORT_REQUESTED" in observed:
            required = tuple(dict.fromkeys([*required, *self.policy.get("importedRequires", [])]))
        missing = {stage for _, stages, _ in exits for stage in required if stage not in stages}
        if queue or not exits:
            missing.update(required)
        if not assess:
            missing.clear()
        for call, status in invalid:
            self.e._finding(self.rule, call, "USE-INACTIVE", "MEDIUM", "停用或删除安排后再次使用密钥",
                            "同一密钥存在生命周期状态禁止使用时继续执行密码操作的路径，请核实返回状态",
                            status, "仅使用有效密钥", [source["code"], call["code"]], "MEDIUM-CPG-CONTROL")
        for call, status, action, allowed in bad_transitions:
            self.e._finding(self.rule, call, "INVALID-TRANSITION", "MEDIUM", "密钥生命周期操作顺序异常",
                            f"状态 {status} 下请求 {action}，规则要求先处于 {'、'.join(allowed)}",
                            status, "、".join(allowed), [source["code"], call["code"]], "MEDIUM-CPG-CONTROL")
        details = []
        for n, action in evidence:
            event, call = next((e, c) for e, c in scoped[n] if e["state"] == action)
            details.append({"file": call["file"], "line": call["line"],
                            "api": event.get("summaryApi", call["name"]), "state": action})
        assessment = "SOURCE_EVIDENCE_INCOMPLETE" if missing else "SOURCE_EVENTS_COMPLETE"
        if not assess:
            assessment = "EXTERNAL_KEY_REVIEW"
        if invalid:
            assessment = "INVALID_USE_PATH"
        elif bad_transitions:
            assessment = "INVALID_TRANSITION"
        summary = {"file": source["file"], "line": source["line"], "api": source["name"],
                   "state": origin_event["state"], "exitStates": sorted({s for s, _, _ in exits}),
                   "profile": self.rule.get("SPEC", ""), "stages": sorted(observed), "events": details,
                   "missingStages": sorted(missing), "assessment": assessment,
                   "externalResponsibilities": self.policy.get("external", []),
                   "scope": "当前入口及已解析包装函数的可见控制流，API执行结果与外部调度待核验"}
        self.e.key_observations.append(summary)
        if missing:
            names = "、".join(LABELS[s] for s in STAGES if s in missing)
            self.e._finding(self.rule, source, "LIFECYCLE-GAPS", "MEDIUM", "密钥生命周期证据不完整",
                            "可见路径缺少阶段证据：" + names, "、".join(sorted(observed)),
                            "补充相应API路径或外部管理证据", [f'{e["file"]}:{e["line"]} {e["api"]} {e["state"]}' for e in details],
                            "MEDIUM-LIFECYCLE-EVIDENCE")


def analyze_key_lifecycle(engine, rule, calls, matches):
    KeyLifecycle(engine, rule, calls, matches).analyze()
