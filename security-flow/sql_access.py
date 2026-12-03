"""Read-only analysis of literal RBAC initialization statements. Never executes SQL."""
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from backend_access import EXT, compiled_source, python_source

EXCLUDED = {".git", ".idea", ".vscode", "target", "build", "out", "dist", "node_modules",
            "__pycache__", ".venv", "venv", "site-packages", ".crypto-sast-reports"}
LEX = re.compile(r"""(?P<space>\s+)|(?P<comment>--[^\n]*|\#[^\n]*|/\*.*?\*/)|(?P<body>(?P<tag>\$(?:[A-Za-z_]\w*)?\$).*?(?P=tag))|(?P<string>'(?:''|\\.|[^'\\])*')|(?P<ident>`[^`]*`|"(?:""|[^"])*")|(?P<word>\w+)|(?P<symbol>.)""", re.S)
ROLE = ("role_key", "role_code", "role_name", "code", "name")
PERM = ("permission_code", "permission_key", "perms", "codename", "code", "name")


def statements(text):
    statement, line = [], 1
    for token in LEX.finditer(text):
        value, kind = token.group(), token.lastgroup
        if kind == "symbol" and value == ";":
            if statement:
                yield statement
            statement = []
        elif kind not in ("space", "comment"):
            if kind == "word":
                value = value.lower()
            elif kind in ("string", "ident"):
                value = value[1:-1].replace(value[0] * 2, value[0])
            statement.append((value, kind, line))
        line += token.group().count("\n")
    if statement:
        yield statement


def groups(tokens):
    """Split a parenthesized list on commas at its own nesting level."""
    items, current, depth = [], [], 0
    for i, tok in enumerate(tokens):
        symbol = tok[0] if tok[1] == "symbol" else None
        if symbol == "(":
            depth += 1
        elif symbol == ")":
            depth -= 1
            if depth == 0:
                return items + [current], i + 1
        if depth == 1 and symbol == ",":
            items.append(current)
            current = []
        elif i:
            current.append(tok)
    raise ValueError("括号不完整")


def table_kind(name, cols):
    words = set(name.rsplit(".",1)[-1].lower().split("_"))
    if {"id","app_label","model"} <= cols and name.rsplit(".",1)[-1] == "django_content_type":
        return "Django 应用模型"
    if {"role_id","conflicting_role_id"} <= cols:
        return "互斥角色"
    if {"role_id","group_id"}.intersection(cols) and ({"permission_id", "perm_id", "menu_id"} & cols):
        return "角色权限关联"
    if "user_id" in cols and {"role_id","group_id"}.intersection(cols):
        return "用户角色关联"
    if words & {"roles", "role", "group", "groups"} and cols.intersection(ROLE):
        return "角色"
    if words & {"permission", "permissions", "menu", "perm"} and cols.intersection(PERM):
        return "权限"
    if {"role_type", "role_id"} & cols and words & {"user", "users", "account"}:
        return "用户内嵌角色"
    return None


def analyze(root):
    schema, rows, findings, gaps, tables = {}, [], [], set(), {}
    grants = []
    def issue(rule, text, loc):
        findings.append(dict(rule=rule, message=text, file=loc[0], line=loc[1]))
    paths, backends, references = [], [], set()
    def ref(permission,loc,framework):
        references.add((permission,*loc,framework))
    for directory, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d.lower() not in EXCLUDED)
        paths.extend(Path(directory, n) for n in sorted(names) if n.lower().endswith(".sql"))
        backends.extend(Path(directory,n) for n in sorted(names) if Path(n).suffix.lower() in EXT)
    for path in backends:
        rel = path.relative_to(root).as_posix()
        try:
            reader = python_source if path.suffix.lower()==".py" else compiled_source
            reader(path,rel,issue,ref)
        except (ValueError, SyntaxError, OSError, UnicodeError, RecursionError):
            gaps.add(f"{rel} 后端源码未完整解析")
    for path in paths:
        rel = path.relative_to(root).as_posix()
        try:
            for toks in statements(path.read_text(encoding="utf-8-sig")):
                w = [t[0].lower() if t[1] in ("word","ident") else t[0] if t[1]=="symbol" else None for t in toks]
                loc = rel, toks[0][2]
                if w[:2] == ["create", "table"] or w[:2] == ["insert", "into"]:
                    create = w[0] == "create"
                    i = 5 if create and w[2:5] == ["if","not","exists"] else 2
                    name = w[i]
                    i += 1
                    while w[i:i+1] == ["."]:
                        name += "." + w[i+1]
                        i += 2
                    cols = []
                    if w[i:i+1] == ["("]:
                        parts, size = groups(toks[i:])
                        if create:
                            for part in parts:
                                tokens = [t[0].lower() if t[1] != "string" else None for t in part]
                                if tokens and tokens[0] in ("is_superuser", "is_admin") and "default" in tokens:
                                    default = tokens.index("default") + 1
                                    if tokens[default:default+1] in (["true"], ["1"]):
                                        issue("AC-SQL-PRIVILEGED-DEFAULT",
                                              f"{name}.{tokens[0]} 默认为启用，新增记录可能自动获得管理权限",
                                              (rel,part[0][2]))
                            cols = [p[0][0].lower() for p in parts if p and p[0][0].lower() not in
                                    ("primary","foreign","constraint","unique","check","key","index")]
                        else:
                            cols = [p[0][0].lower() for p in parts if len(p)==1]
                        i += size
                    if create:
                        schema[name] = cols
                        kind = table_kind(name,set(cols))
                        if kind:
                            tables[name] = kind
                        continue
                    if w[i:i+1] != ["values"]:
                        gaps.add(f"{rel}:{loc[1]} 动态写入未还原")
                        continue
                    i += 1
                    while w[i:i+1] == ["("]:
                        parts, size = groups(toks[i:])
                        vals = [p[0][0] if len(p)==1 and (p[0][1]=="string" or p[0][0].isdigit()) else None for p in parts]
                        if table_kind(name,set(cols or schema.get(name,[]))) or (not cols and name not in schema):
                            rows.append((name,cols,vals,(rel,toks[i][2])))
                        i += size
                        if w[i:i+1] != [","]:
                            break
                        i += 1
                    if i < len(w):
                        gaps.add(f"{rel}:{loc[1]} 写入附加子句需复核")
                elif w[:2] in (["create","role"],["alter","role"],["create","user"],["alter","user"]):
                    if {"superuser","bypassrls"}.intersection(w[3:]):
                        issue("AC-SQL-ELEVATED-ROLE","数据库主体被赋予超级用户或绕过行级安全的属性，请核对用途",loc)
                elif w[:1] == ["grant"] and "to" in w and "on" in w:
                    recipients = w[w.index("to")+1:]
                    if "public" in recipients and {"all","update","insert","delete","truncate","create"}.intersection(w[1:w.index("on")]):
                        grants.append(loc)
                elif w[0] in ("update","delete","alter","revoke","drop","call","do","replace","truncate","merge"):
                    gaps.add(f"{rel}:{loc[1]} 存在变更语句，需核对部署后的有效授权")
        except (UnicodeError, OSError, ValueError, IndexError, TypeError):
            gaps.add(f"{rel} 文件或语句未完整解析")
    for loc in grants:
        issue("AC-SQL-PUBLIC","初始化脚本向 PUBLIC 授予写入、创建或全部权限，请核对授权范围",loc)
    roles, permissions, bindings, members = defaultdict(set), defaultdict(set), [], []
    app_labels, django_permissions = defaultdict(set), []
    exclusions = set()
    inline_roles = defaultdict(set)
    for name, columns, vals, loc in rows:
        columns = columns or schema.get(name,[])
        if len(columns) != len(vals):
            gaps.add(f"{name} 的列顺序或值数量未确认")
            continue
        row = dict(zip(columns, vals))
        kind = tables.get(name) or table_kind(name,set(columns))
        if not kind:
            continue
        tables[name] = kind
        def first(keys):
            return next((row[k] for k in keys if row.get(k) is not None),None)
        if kind == "Django 应用模型" and row.get("id") and row.get("app_label"):
            app_labels[row["id"]].add(row["app_label"])
        if kind in ("角色","权限"):
            role = kind == "角色"
            ident = first(("id","role_id") if role else ("id","permission_id","perm_id","menu_id"))
            label = first(ROLE if role else PERM)
            if ident is not None and label is not None:
                if not role and row.get("content_type_id") and row.get("codename"):
                    django_permissions.append((ident,row["content_type_id"],row["codename"]))
                else:
                    (roles if role else permissions)[ident].add(label)
            else:
                gaps.add(f"{name} 的标识或编码需复核")
        elif kind == "用户内嵌角色":
            value = first(("role_type","role_id"))
            if value is not None:
                inline_roles[value].add(name)
        elif kind == "互斥角色" and row.get("role_id") and row.get("conflicting_role_id"):
            exclusions.add(frozenset((row["role_id"],row["conflicting_role_id"])))
        elif kind == "角色权限关联":
            bindings.append((first(("role_id","group_id")),first(("permission_id","perm_id","menu_id")),loc))
        elif kind == "用户角色关联":
            members.append((row.get("user_id"),first(("role_id","group_id")),loc))
    for pid,content_type,code in django_permissions:
        if len(app_labels[content_type]) == 1:
            permissions[pid].add(next(iter(app_labels[content_type])) + "." + code)
        else:
            gaps.add(f"Django 权限 {code} 的应用标签未解析")
    # Multiple application models can reuse integer IDs. Do not join across catalogs.
    if any(list(tables.values()).count(kind) > 1 for kind in ("角色", "权限")):
        gaps.add("存在多个角色或权限目录，外键归属需复核，跳过跨表 ID 推断")
        bindings.clear()
        members.clear()
    grants_by_permission = defaultdict(set)
    for rid,pid,loc in bindings:
        r,p = roles[rid],permissions[pid]
        if len(r)!=1 or len(p)!=1:
            gaps.add(f"{loc[0]}:{loc[1]} 角色或权限引用缺少唯一的初始化定义")
            continue
        role,perm = next(iter(r)),next(iter(p))
        grants_by_permission[perm].add(role)
        if perm in ("*","*:*:*"):
            issue("AC-SQL-WILDCARD",f"角色 {role} 获得通配权限 {perm}，需核对最小权限",loc)
    assignments = defaultdict(set)
    for user,rid,loc in members:
        if user is None or len(roles[rid])!=1:
            gaps.add(f"{loc[0]}:{loc[1]} 用户角色关联未解析")
            continue
        for other in assignments[user]:
            if other != rid and frozenset((other,rid)) in exclusions:
                issue("AC-SQL-SEPARATION","用户同时获授 SQL 明确声明互斥的角色 "+next(iter(roles[other]))+" 与 "+next(iter(roles[rid])),loc)
        assignments[user].add(rid)
    if paths and not tables:
        gaps.add("未识别应用角色或权限表")
    if paths and not bindings:
        gaps.add("未识别角色到权限的初始化映射，需核对内嵌角色或外部授权")
    evidence = []
    for perm,file,line,framework in sorted(references):
        if framework == "Java 角色值比较":
            origin = "、".join(sorted(inline_roles[perm]))
            evidence.append(f"{file}:{line} 后端比较角色值 {perm}" + (f"，SQL 的 {origin} 初始化记录中存在相同角色值" if origin else ""))
            continue
        # Django stores the codename separately from the application label.
        # Compare fully-qualified values only when they actually occur.
        mapped = sorted(grants_by_permission.get(perm, ()))
        if mapped:
            evidence.append(f"{file}:{line} {framework} 引用 {perm}；SQL 已授予角色 {', '.join(mapped)}")
        else:
            evidence.append(f"{file}:{line} {framework} 引用权限 {perm}")
            if paths:
                gaps.add(f"{file}:{line} 权限 {perm} 未在可解析的 SQL 角色授权中精确匹配")
    return dict(files=len(paths),backendFiles=len(backends),evidence=evidence,tables=tables,findings=findings,gaps=sorted(gaps))


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(json.dumps(analyze(Path(sys.argv[1])),ensure_ascii=False),encoding="utf-8")
