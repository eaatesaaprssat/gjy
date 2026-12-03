"""Collect explicit framework authorization decisions and literal permission references."""
import ast
import re
import tokenize

C_TOKENS = re.compile(r'//[^\n]*|/\*.*?\*/|"""[\s\S]*?"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\w+|[^\s]', re.S)
JAVA_PERM = re.compile(r"""\bhasAuthority\(\s*'([^']+)'\s*\)""")
EXT = {".java",".py",".c",".cc",".cpp",".cxx",".h",".hpp",".hxx"}


def python_source(path, rel, issue, ref):
    with tokenize.open(path) as stream:
        tree = ast.parse(stream.read())
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for item in node.names:
                aliases[item.asname or item.name] = (node.module or "") + "." + item.name
        elif isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".")[0]] = item.name if item.asname else item.name.split(".")[0]

    def qualified(node):
        name = ast.unparse(node)
        first, dot, rest = name.partition(".")
        return aliases.get(first,first) + dot + rest

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args:
            method = ast.unparse(node.func)
            django = method.endswith(".user.has_perm") or qualified(node.func) == "django.contrib.auth.decorators.permission_required"
            if django and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value,str):
                ref(node.args[0].value,(rel,node.lineno),"Django")
        if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call):
            method = ast.unparse(node.value.func)
            if method.endswith((".user.has_perm",".user.has_perms",".user.has_module_perms")):
                issue("AC-CODE-IGNORED","独立调用用户权限查询后丢弃布尔结果，此处无法阻止未获权用户继续执行",(rel,node.lineno))
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            methods, permissions = set(),set()
            for dec in node.decorator_list:
                if not isinstance(dec,ast.Call) or not dec.args or not isinstance(dec.args[0],(ast.List,ast.Tuple)):
                    continue
                api = qualified(dec.func)
                if api == "rest_framework.decorators.api_view":
                    methods.update(x.value.upper() for x in dec.args[0].elts if isinstance(x,ast.Constant) and isinstance(x.value,str))
                if api == "rest_framework.decorators.permission_classes":
                    permissions.update(qualified(x) for x in dec.args[0].elts)
            if methods & {"POST","PUT","PATCH","DELETE"} and permissions == {"rest_framework.permissions.AllowAny"}:
                issue("AC-CODE-PUBLIC-WRITE","DRF 写入口明确声明 AllowAny，请核对匿名写入是否符合业务用途",(rel,node.lineno))


def compiled_source(path, rel, issue, ref):
    source = path.read_text(encoding="utf-8-sig")
    tokens, lines, line = [],[],1
    end = 0
    for m in C_TOKENS.finditer(source):
        line += source.count("\n",end,m.start())
        value = m.group()
        if not value.startswith(("//","/*")):
            tokens.append(value)
            lines.append(line)
        line += value.count("\n")
        end = m.end()
    java = path.suffix.lower()==".java"
    shiro = java and "org.apache.shiro" in "".join(tokens)
    spring = java and "org.springframework.security" in "".join(tokens)
    for i, name in enumerate(tokens):
        loc = rel,lines[i]
        if java and name=="getRoleType" and tokens[i+1:i+3]==["(",")"] and tokens[i+3:i+5] in (["=","="],["!","="]) and i+5<len(tokens) and tokens[i+5].isdigit():
            ref(tokens[i+5],loc,"Java 角色值比较")
        if spring and name == "PreAuthorize" and tokens[i+1:i+2]==["("] and i+2<len(tokens):
            expr = tokens[i+2]
            if expr.startswith('"'):
                for permission in JAVA_PERM.findall(expr):
                    ref(permission,loc,"Spring")
        if shiro and name in ("RequiresPermissions","isPermitted","checkPermission") and tokens[i+1:i+2]==["("] and i+2<len(tokens):
            literal = tokens[i+2]
            if literal.startswith('"') and literal.endswith('"'):
                ref(literal[1:-1],loc,"Shiro")
        if spring and name=="anyRequest" and tokens[i+1:i+7]==["(",")",".","permitAll","(",")"] and tokens[i-1:i]==["."]:
            issue("AC-CODE-PUBLIC-FALLBACK","Spring 规则对剩余所有请求采用 permitAll，请核对兜底范围",loc)
        boolean = (shiro and name in ("isPermitted","hasRole")) or (not java and name=="polkit_authorization_result_get_is_authorized")
        if not boolean or tokens[i+1:i+2]!=["("]:
            continue
        # Accept only a standalone call expression. Results in conditions,
        # assignments, returns or nested arguments have a consumer.
        start = i
        while start>=2 and tokens[start-1]=="." and tokens[start-2].isidentifier():
            start -= 2
        if shiro and tokens[max(0,i-6):i] == ["SecurityUtils",".","getSubject","(",")","."]:
            start = i-6
        if start and tokens[start-1] not in (";","{","}"):
            continue
        depth = 1
        for j in range(i+2,len(tokens)):
            depth += int(tokens[j]=="(")-int(tokens[j]==")")
            if not depth:
                if tokens[j+1:j+2]==[";"]:
                    issue("AC-CODE-IGNORED","授权查询的返回值被丢弃，此处没有按授权结果决定是否继续",loc)
                break
