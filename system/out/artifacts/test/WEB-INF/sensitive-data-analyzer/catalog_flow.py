"""Project-specific sensitive sources and evidence trails on Joern CPG facts."""
import json
import os
import re
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import urlsplit


def catalog_path(project):
    explicit = os.environ.get("CRYPTO_SENSITIVE_CATALOG")
    return Path(explicit) if explicit else Path(project) / "data-catalog.json"


def load_catalog(path):
    entries = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(entries, list):
        raise ValueError("清单顶层应为数组")
    for index, item in enumerate(entries, 1):
        if not isinstance(item, dict) or item.get("kind") not in ("data", "file", "database"):
            raise ValueError(f"第 {index} 项 kind 无效")
        if not isinstance(item.get("name"), str) or not item["name"].strip():
            raise ValueError(f"第 {index} 项缺少 name")
        aliases = item.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(s, str) and s.strip() for s in aliases):
            raise ValueError(f"第 {index} 项 aliases 应为字符串数组")
    return entries


def api(call):
    return call.get("name", "").lower()


def args(call):
    return sorted(call.get("arguments", []), key=lambda a: a["index"])


def literals(text):
    return [m.group(2) for m in re.finditer(r"""(['"])((?:\\.|(?!\1).)*?)\1""", text)]


def select_from(sql, target):
    # Recognize concrete FROM/JOIN relations, including schema-qualified SQL identifiers.
    clean = re.sub(r"'(?:''|[^'])*'|--[^\n]*|/\*.*?\*/", " ", sql, flags=re.S)
    if not re.match(r"\s*(select|with)\b", clean, re.I):
        return False
    clean = re.sub(r'["\x60\[\]]', '', clean)
    relations = re.findall(r'\b(?:from|join)\s+([\w$]+(?:\s*\.\s*[\w$]+)*)', clean, re.I)
    return any(target.casefold() in [rel, *rel.split(".")] for relation in relations
               for rel in [re.sub(r"\s+", "", relation).casefold()])


OPEN = set("open fopen ifstream fileinputstream filereader bufferedreader path get of".split())
READ = set("read readline readlines readallbytes readstring read_text read_bytes fread fgets getline".split())
QUERY = set("execute executequery rawquery query preparestatement sqlite3_prepare_v2 sqlite3_prepare_v3 mysql_query".split())
FETCH = set("fetchone fetchall fetchmany getstring getbytes getint getlong getobject sqlite3_column_text sqlite3_column_blob sqlite3_column_int mysql_fetch_row".split())
WRITE = set("write writelines writebytes writestring write_text write_bytes fwrite fprintf fputs send sendall sendto print println execute executemany executeupdate sqlite3_step save persist".split())
CHECKS = {
    "完整性校验": set("compare_digest isequal equals memcmp crc32 digest hexdigest sha256 verify verify_digest evp_digestverifyfinal".split()),
    "防篡改": set("hmac verify verify_digest decrypt_and_verify evp_digestverifyfinal crypto_auth_verify crypto_sign_verify_detached".split()),
    "一致性保障": set("compareandset compare_exchange_strong compare_exchange_weak".split()),
}
TX = {"begin", "begintransaction", "setautocommit"}
COMMIT = {"commit", "endtransaction"}


class Graph:
    def __init__(self, facts):
        self.calls = facts.get("calls", [])
        self.nodes = {}
        self.edges = defaultdict(set)
        self.cfg = defaultdict(set)
        self.receivers = defaultdict(list)
        self.entries = {m["fullName"]: m.get("cfgEntries", []) for m in facts.get("methods", [])}
        for node in facts.get("identifiers", []) + facts.get("parameters", []) + facts.get("literals", []):
            self.nodes[node["id"]] = node
        for call in self.calls:
            self.nodes[call["id"]] = call
            scope = (call.get("file"), call.get("caller"))
            receiver = next((a["code"] for a in args(call) if a["index"] == 0), "") or call.get("receiver")
            if not receiver:
                match = re.search(r"(\w+)\s*(?:\.|->)\s*" + re.escape(call["name"]) + r"\s*\(", call.get("code", ""))
                receiver = match.group(1) if match else ""
            if receiver:
                self.receivers[scope, receiver].append(call)
            for arg in args(call):
                self.nodes.setdefault(arg["id"], {**call, **arg, "name": arg["code"]})
                self.edges[arg["id"]].add(call["id"])
            operands = args(call)
            if api(call) == "<operator>.assignment" and len(operands) == 2:
                self.edges[operands[1]["id"]].add(operands[0]["id"])
        for edge in facts.get("ddgEdges", []):
            # Joern models unknown native calls as possibly modifying every argument.
            # Distinct local identifiers are not copies solely because they share a call.
            target = str(edge.get("targetCode", ""))
            variable = str(edge.get("variable", ""))
            if variable and (not re.fullmatch(r"[\w$]+", target) or target == variable.lstrip("&")):
                self.edges[edge["source"]].add(edge["target"])
            for side in ("source", "target"):
                self.nodes.setdefault(edge[side], {"code": edge.get(side+"Code",""), "file":edge.get("file",""), "line":edge.get("line",0)})
        for edge in facts.get("cfgEdges", []):
            self.cfg[edge["source"]].add(edge["target"])
        for edge in facts.get("sensitiveCallEdges", []):
            self.edges[edge["source"]].add(edge["target"])

    @staticmethod
    def traverse(edges, starts, blocked=None):
        parents = {node: None for node in starts if node != blocked}
        queue = deque(parents)
        while queue:
            node = queue.popleft()
            for child in edges.get(node, ()):
                if child not in parents and child != blocked:
                    parents[child] = node
                    queue.append(child)
        return parents

    def dominates(self, call, sink):
        starts = self.entries.get(call.get("caller"), [])
        if not starts or call.get("caller") != sink.get("caller"):
            return False
        return (sink["id"] in self.traverse(self.cfg, [call["id"]])
                and sink["id"] not in self.traverse(self.cfg, starts, call["id"]))

    def sources(self, item):
        self.origins = {}
        names = {item["name"], *item.get("aliases", [])}
        if item["kind"] == "data":
            return {i for i,n in self.nodes.items() if n.get("name", n.get("code")) in names}
        file_mode = item["kind"] == "file"
        starts = set()
        # A named connection can scope an unqualified SELECT to the configured database.
        database_handles = []
        if not file_mode:
            for call in self.calls:
                if api(call) not in {"connect","getconnection","sqlite3_open","sqlite3_open_v2","mysql_real_connect"}:
                    continue
                values = [v for a in args(call) for v in literals(a["code"])]
                destinations = {v for v in values if api(call) in {"sqlite3_open","sqlite3_open_v2","connect"}}
                for v in values:
                    if "://" in v:
                        try:
                            destinations.add(urlsplit(v.removeprefix("jdbc:")).path.strip("/"))
                        except ValueError:
                            continue
                    elif v.startswith("jdbc:sqlite:"):
                        destinations.add(v[len("jdbc:sqlite:"):])
                if api(call) == "mysql_real_connect":
                    destinations.update(v for a in args(call) if a["index"] == 5 for v in literals(a["code"]))
                if names & destinations:
                    database_handles.append(call["id"])
                    if api(call).startswith("sqlite3_open"):
                        database_handles.extend(a["id"] for a in args(call) if a["index"] == 2)
        connected = self.traverse(self.edges, database_handles)
        literal_values = defaultdict(set)
        for node in self.nodes.values():
            code = node.get("code", "")
            if len(code) < 2 or code[0] not in {"'", '"'} or code[-1] != code[0]:
                continue
            values = literals(code)
            if len(values) != 1:
                continue
            value = values[0]
            if file_mode:
                relevant = value.replace("\\", "/") in names or value.replace("\\", "/").split("/")[-1] in names
            else:
                relevant = any(select_from(value, n) for n in names)
            if relevant:
                for reached in self.traverse(self.edges, [node["id"]]):
                    literal_values[reached].add(value)
        for call in self.calls:
            name = api(call)
            if name not in (OPEN | READ | {"<init>"} if file_mode else QUERY):
                continue
            values = [s for arg in args(call) for s in (*literals(arg["code"]), *literal_values.get(arg["id"], ()))]
            if file_mode:
                matched = any(v.replace("\\","/") == n.replace("\\","/") or
                              ("/" not in n.replace("\\","/") and v.replace("\\","/").split("/")[-1] == n)
                              for v in values for n in names)
            else:
                matched = any(select_from(v, n) for v in values for n in names) or (
                    call["id"] in connected and any(re.match(r"\s*select\b", v, re.I) for v in values))
            if not matched:
                continue
            if file_mode and name in READ:
                starts.add(call["id"])
                continue
            handles = [call["id"]]
            if name.startswith("sqlite3_prepare"):
                handles += [a["id"] for a in args(call) if a["index"] == 4]
            downstream = self.traverse(self.edges, handles)
            readers = [c for c in self.calls if api(c) in (READ if file_mode else FETCH) and c["id"] in downstream]
            # DB-API execute/fetch often operate on the same cursor without a return-value edge.
            if not file_mode and name == "execute":
                scope = (call.get("file"), call.get("caller"))
                for (s, receiver), events in self.receivers.items():
                    if s != scope or call not in events:
                        continue
                    for event in events:
                        if api(event) not in FETCH or not self.dominates(call, event):
                            continue
                        if any(q != call and api(q) in QUERY and q["id"] in self.traverse(self.cfg,[call["id"]])
                               and event["id"] in self.traverse(self.cfg,[q["id"]]) for q in events):
                            continue
                        readers.append(event)
            for reader in readers:
                starts.add(reader["id"])
                self.origins[reader["id"]] = call
                if api(reader) in {"fread","fgets","read","getline"}:
                    for arg in args(reader):
                        if arg["index"] == (2 if api(reader) == "read" and not reader.get("receiver") else 1):
                            starts.add(arg["id"])
                            self.origins[arg["id"]] = call
            if not file_mode and name in {"query","rawquery"} and not readers:
                starts.add(call["id"])
        return starts


def payload_arguments(call):
    """Exclude output handles and destination paths from a content-write match."""
    name = api(call)
    operands = args(call)
    positions = {"fputs": {1}, "fwrite": {1}, "fprintf": None,
                 "write_text": {1}, "write_bytes": {1}, "sendto": {1, 2}}
    if name == "write" and (call.get("receiver") == "Files" or "java.nio.file.Files." in call.get("methodFullName","")):
        return [a for a in operands if a["index"] == 2]
    if name == "writestring":
        return [a for a in operands if a["index"] == 2]
    if name == "fprintf":
        return [a for a in operands if a["index"] >= 2]
    indices = positions.get(name)
    return [a for a in operands if a["index"] in indices] if indices else [a for a in operands if a["index"] > 0]


def analyze(project, facts):
    path = catalog_path(project)
    if not path.is_file():
        return {"status":"NO_CATALOG", "traces":[]}
    try:
        items = load_catalog(path)
    except (ValueError, OSError) as exc:
        return {"status":"INVALID_CATALOG", "message":str(exc), "traces":[]}
    if not facts or facts.get("dataflowStatus") == "DEGRADED" or not facts.get("ddgEdges"):
        return {"status":"INSUFFICIENT_GRAPH", "message":"数据依赖图缺失或降级", "traces":[]}
    graph = Graph(facts)
    traces, inventory = [], []
    for item in items:
        starts = graph.sources(item)
        parents = graph.traverse(graph.edges, starts)
        inventory.append({"kind":item["kind"],"name":item["name"],"sourceCount":len(starts)})
        uses = [c for c in graph.calls if c["id"] in parents]
        for sink in uses:
            if api(sink) not in WRITE or (api(sink) == "execute" and any(re.match(r"\s*select\b",s,re.I) for s in literals(sink["code"]))):
                continue
            contents = [a["id"] for a in payload_arguments(sink) if a["id"] in parents]
            if not contents:
                continue
            evidence = {}
            for label, methods in CHECKS.items():
                checks = [c for c in uses if api(c) in methods and graph.dominates(c,sink)]
                evidence[label] = []
                for check in checks:
                    result_flow = graph.traverse(graph.edges, [check["id"]])
                    branches = [n for n in result_flow if len(graph.cfg.get(n, ())) > 1]
                    gates_use = any(
                        graph.dominates({**check, "id": branch}, sink) and
                        len({sink["id"] in graph.traverse(graph.cfg, [child], branch)
                             for child in graph.cfg[branch]}) > 1 for branch in branches)
                    detail = "结果控制到达使用点的分支" if gates_use else "观察到调用，失败处置待核验"
                    evidence[label].append(f"{check['name']}@{check.get('line',0)}（{detail}）")
            for mac in uses:
                if not (api(mac) == "hmac" or (api(mac) == "new" and
                        re.match(r"(?:hmac|HMAC)\.new\(", mac.get("code","")))):
                    continue
                derived = graph.traverse(graph.edges, [mac["id"]])
                for comparison in uses:
                    if (comparison["id"] in derived and api(comparison) in {"compare_digest","isequal","memcmp"}
                            and graph.dominates(comparison,sink)):
                        evidence["防篡改"].append(f"带密钥 MAC@{mac['line']} → 标签比较@{comparison['line']}，需核验密钥和预期标签来源")
            # Optimistic writes are candidate evidence; affected-row checking still needs review.
            if re.search(r"\bUPDATE\b.*\bWHERE\b.*\bversion\s*=",sink["code"],re.I|re.S):
                evidence["一致性保障"].append("带 version 条件的更新，需核对受影响行数")
            scope = (sink.get("file"), sink.get("caller"))
            for (s, receiver), events in graph.receivers.items():
                if s != scope or sink not in events:
                    continue
                if any(api(c) in TX and (api(c) != "setautocommit" or "false" in c["code"].lower())
                       and graph.dominates(c,sink) for c in events) and any(
                    api(c) in COMMIT and graph.dominates(sink,c) for c in events):
                    evidence["一致性保障"].append("同一接收对象出现事务边界，需核对提交与回滚")
            chain = [{"id":sink["id"], "file":sink.get("file",""), "line":sink.get("line",0),"code":sink["code"][:200]}]
            node = contents[0]
            while node is not None:
                entry = graph.nodes.get(node, {})
                chain.append({"id":node,"file":entry.get("file",""),"line":entry.get("line",0),
                              "code":entry.get("code","")[:200]})
                if parents[node] is None and node in graph.origins:
                    origin = graph.origins[node]
                    chain.append({k:origin.get(k) for k in ("id","file","line","code")})
                node = parents[node]
            traces.append({"name":item["name"],"kind":item["kind"],"sink":sink["name"],
                           "file":sink.get("file",""),"line":sink.get("line",0),
                           "path":chain[::-1],"evidence":evidence})
    return {"status":"ANALYZED","catalog":path.name,"inventory":inventory,"traces":traces}


def attach(payload, project, facts):
    assessment = analyze(project, facts)
    payload["sensitiveData"] = assessment
    def finding(location, rule, message, path):
        return dict(ruleId=rule, title="敏感数据保护证据待核验", severity="MEDIUM",
                    algorithm="SensitiveData", category="DATA_PROTECTION", confidence="REVIEW",
                    file=location.get("file","data-catalog.json"), line=location.get("line",0), column=0,
                    api=location.get("sink",""), message=message, evidence=message, actual=message,
                    expected="确认同一数据的完整性、防篡改和一致性证据", dataFlow=path,
                    recommendation="核对校验失败分支、认证依据、事务范围和并发更新结果")
    findings = payload.setdefault("findings", [])
    if assessment["status"] in {"INSUFFICIENT_GRAPH","INVALID_CATALOG"}:
        findings.append(finding({}, "SD-COVERAGE", assessment["message"], []))
    for trace in assessment["traces"]:
        chain = [f"{n['file']}:{n['line']} {n['code']}" for n in trace["path"]]
        detail = "，".join(label+"="+(" / ".join(e) if e else "未见静态证据") for label,e in trace["evidence"].items())
        message = f"{trace['kind']} {trace['name']} → {trace['sink']}。{detail}"
        findings.append(finding(trace, "SD-FLOW-REVIEW", message, chain))

