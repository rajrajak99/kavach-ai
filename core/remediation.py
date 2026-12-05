"""
Kavach AI — Context-Preserving Surgical Remediation Engine.
Synthesizes compile-ready, variable-preserving auto-patches across Python,
JavaScript/TypeScript, and Go without emitting dummy table/variable names.
"""

import ast
import re
from typing import Any, List, Optional, Tuple


_QUOTE_PAIRS = {("'", "'"), ('"', '"')}


def _unparse(node: ast.AST) -> str:
    """Safely unparse a Python AST expression node into source text."""
    try:
        return ast.unparse(node).strip()
    except Exception:
        return "value"


def infer_env_var_name(var_name: str, default_name: str = "API_SECRET") -> str:
    """Convert camelCase/snake_case identifier names into canonical UPPER_SNAKE env var keys."""
    raw = (var_name or "").strip().split(".")[-1].strip()
    if not raw:
        return default_name
    raw = re.sub(r"[^a-zA-Z0-9_]", "_", raw)
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw)
    snake = re.sub(r"_+", "_", snake).strip("_").upper()
    return snake or default_name


def synthesize_secret_replacement(line_str: str, language: str = "python") -> Optional[str]:
    """
    Replace a hardcoded string secret assignment with an environment variable lookup
    that preserves the actual variable name and indentation.
    """
    indent = line_str[: len(line_str) - len(line_str.lstrip())]
    stripped = line_str.strip()

    if language == "python":
        m = re.match(r"^([a-zA-Z_][a-zA-Z0-9_\.]*)\s*(?::\s*[^=]+)?=\s*([\"']).*\2\s*(?:#.*)?$", stripped)
        if m:
            lhs = m.group(1)
            env_name = infer_env_var_name(lhs, "API_SECRET")
            return f'{indent}{lhs} = os.environ.get("{env_name}", "")'
        m_env = re.search(r'(os\.environ\.get|os\.getenv)\(\s*(["\'])([^"\']+)\2', stripped)
        if m_env:
            env_key = m_env.group(3)
            lhs_prefix = stripped.split("=")[0].strip() if "=" in stripped and not stripped.startswith(("os.", "return ")) else ""
            expr = f'{m_env.group(1)}("{env_key}", "")'
            return f"{indent}{lhs_prefix} = {expr}" if lhs_prefix else f"{indent}{expr}"

    elif language in ("javascript", "typescript"):
        m = re.match(r"^((?:const|let|var)\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?::\s*[^=]+)?=\s*([\"'`]).*\3\s*;?", stripped)
        if m:
            decl = m.group(1) or ""
            ident = m.group(2)
            env_name = infer_env_var_name(ident, "API_SECRET")
            semi = ";" if stripped.endswith(";") else ""
            return f'{indent}{decl}{ident} = process.env.{env_name} ?? ""{semi}'

    elif language == "go":
        m = re.match(r"^([a-zA-Z_][a-zA-Z0-9_]*)\s*(:?=)\s*[\"`'].*[\"`']\s*$", stripped)
        if m:
            ident, op = m.group(1), m.group(2)
            env_name = infer_env_var_name(ident, "API_SECRET")
            return f'{indent}{ident} {op} os.Getenv("{env_name}")'

    return None


def _extract_sql_from_ast(
    node: ast.AST,
    style: str = "qmark",
    symbol_table: Optional[dict] = None,
) -> Optional[Tuple[str, List[str]]]:
    """
    Reconstruct parameterized SQL + parameter expression list from JoinedStr, BinOp (+/%), or .format().
    Supports style='qmark' (?), style='format' (%s), or style='named' (:param).
    """
    sym = symbol_table or {}
    raw_tokens: List[Tuple[str, str]] = []  # ('lit', text) or ('expr', expr_code)

    def _collect(cur: ast.AST) -> bool:
        if isinstance(cur, ast.Constant) and isinstance(cur.value, str):
            raw_tokens.append(("lit", cur.value))
            return True
        if isinstance(cur, ast.Name) and cur.id in sym:
            raw_tokens.append(("lit", sym[cur.id]))
            return True
        if isinstance(cur, ast.JoinedStr):
            for v in cur.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    raw_tokens.append(("lit", v.value))
                elif isinstance(v, ast.FormattedValue):
                    raw_tokens.append(("expr", _unparse(v.value)))
                else:
                    return False
            return True
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Add):
            return _collect(cur.left) and _collect(cur.right)
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Mod):
            if isinstance(cur.left, ast.Constant) and isinstance(cur.left.value, str):
                tpl = cur.left.value
                args: List[str]
                if isinstance(cur.right, ast.Tuple):
                    args = [_unparse(e) for e in cur.right.elts]
                else:
                    args = [_unparse(cur.right)]
                parts = re.split(r"%[sdfr]", tpl)
                if len(parts) - 1 == len(args):
                    for idx, p_text in enumerate(parts):
                        if p_text:
                            raw_tokens.append(("lit", p_text))
                        if idx < len(args):
                            raw_tokens.append(("expr", args[idx]))
                    return True
        if (
            isinstance(cur, ast.Call)
            and isinstance(cur.func, ast.Attribute)
            and cur.func.attr == "format"
            and isinstance(cur.func.value, ast.Constant)
            and isinstance(cur.func.value.value, str)
        ):
            tpl = cur.func.value.value
            parts = re.split(r"\{[^{}]*\}", tpl)
            args = [_unparse(a) for a in cur.args] + [_unparse(kw.value) for kw in cur.keywords]
            if args and len(parts) - 1 == len(args):
                for idx, p_text in enumerate(parts):
                    if p_text:
                        raw_tokens.append(("lit", p_text))
                    if idx < len(args):
                        raw_tokens.append(("expr", args[idx]))
                return True
        # Arbitrary expression mixed into + concat: e.g. "... " + var
        raw_tokens.append(("expr", _unparse(cur)))
        return True

    if not _collect(node):
        return None
    if not any(kind == "expr" for kind, _ in raw_tokens):
        return None

    # Merge adjacent literal tokens first so "' {x} '" quote cleanup sees clean boundaries
    merged: List[Tuple[str, str]] = []
    for kind, val in raw_tokens:
        if kind == "lit" and merged and merged[-1][0] == "lit":
            merged[-1] = ("lit", merged[-1][1] + val)
        elif kind == "lit" and val == "":
            continue
        else:
            merged.append((kind, val))

    # Strip matching quotes wrapping an interpolated value: e.g. '... = ' + {x} + '\'' -> '... = ' + ?
    cleaned = [list(item) for item in merged]
    for i, (kind, _) in enumerate(cleaned):
        if kind != "expr":
            continue
        has_prev = i > 0 and cleaned[i - 1][0] == "lit"
        has_next = i + 1 < len(cleaned) and cleaned[i + 1][0] == "lit"
        if has_prev and has_next:
            prev_s, next_s = cleaned[i - 1][1], cleaned[i + 1][1]
            if prev_s and next_s and (prev_s[-1], next_s[0]) in _QUOTE_PAIRS:
                cleaned[i - 1][1] = prev_s[:-1]
                cleaned[i + 1][1] = next_s[1:]

    sql_out: List[str] = []
    params: List[str] = []
    used_names: set = set()
    p_idx = 0
    for kind, val in cleaned:
        if kind == "lit":
            sql_out.append(val)
        else:
            p_idx += 1
            if style == "format":
                ph = "%s"
            elif style == "named":
                base_n = re.sub(r"[^a-zA-Z0-9_]", "_", val.split(".")[-1]).strip("_") or f"param_{p_idx}"
                if base_n[0].isdigit():
                    base_n = f"p_{base_n}"
                cand = base_n
                suffix = 2
                while cand in used_names:
                    cand = f"{base_n}_{suffix}"
                    suffix += 1
                used_names.add(cand)
                ph = f":{cand}"
                params.append(f"{cand}={val}")
                sql_out.append(ph)
                continue
            else:
                ph = "?"
            params.append(val)
            sql_out.append(ph)

    sql_str = " ".join("".join(sql_out).split()).strip()
    if not sql_str:
        return None
    return sql_str, params


def synthesize_python_sqli_fix(
    call_node: ast.Call,
    query_ast: ast.AST,
    indent_str: str = "",
    style: str = "qmark",
    is_orm_text: bool = False,
    symbol_table: Optional[dict] = None,
) -> Optional[str]:
    """
    Build a parameterized Python execute() or SQLAlchemy text().bindparams() fix preserving
    the exact receiver object, SQL statement structure, and variable expressions.
    """
    target_style = "named" if is_orm_text else style
    extracted = _extract_sql_from_ast(query_ast, style=target_style, symbol_table=symbol_table)
    if not extracted:
        return None

    sql_str, params = extracted
    sql_escaped = sql_str.replace('"', '\\"')

    if is_orm_text:
        fn_name = _unparse(call_node.func)
        if fn_name in ("raw", "extra") or fn_name.endswith((".raw", ".extra")):
            param_list = ", ".join(p.split("=", 1)[1] for p in params)
            return (
                f"{indent_str}# Safe parameterized ORM raw query (prevents SQL injection)\n"
                f'{indent_str}{fn_name}("{sql_escaped}", [{param_list}])'
            )
        bind_args = ", ".join(params)
        return (
            f"{indent_str}# Safe parameterized SQLAlchemy query (prevents SQL injection)\n"
            f'{indent_str}text("{sql_escaped}").bindparams({bind_args})'
        )

    callee = _unparse(call_node.func)
    if len(params) == 1:
        param_tuple = f"({params[0]},)"
    else:
        param_tuple = f"({', '.join(params)})"

    return (
        f"{indent_str}# Safe parameterized query (prevents SQL injection)\n"
        f'{indent_str}{callee}("{sql_escaped}", {param_tuple})'
    )


def synthesize_python_cmd_fix(
    cmd_node: ast.AST,
    indent_str: str = "",
    has_shell_true: bool = True,
) -> str:
    """Build a shell=False / shlex-safe subprocess remediation preserving the actual command variables."""
    if isinstance(cmd_node, ast.JoinedStr):
        tokens: List[List[Tuple[str, str]]] = [[]]
        ok = True
        for v in cmd_node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                for seg in re.split(r"(\s+)", v.value):
                    if not seg:
                        continue
                    if seg.isspace():
                        if tokens[-1]:
                            tokens.append([])
                    else:
                        tokens[-1].append(("lit", seg))
            elif isinstance(v, ast.FormattedValue):
                tokens[-1].append(("expr", _unparse(v.value)))
            else:
                ok = False
                break

        argv_items: List[str] = []
        for tok in tokens:
            if not tok:
                continue
            # Strip wrapping shell quotes around a standalone interpolated token: '{arg}' -> {arg}
            if len(tok) >= 2 and tok[0][0] == "lit" and tok[-1][0] == "lit":
                q0, q1 = tok[0][1][:1], tok[-1][1][-1:]
                if (q0, q1) in _QUOTE_PAIRS and tok[0][1].startswith(q0) and tok[-1][1].endswith(q1):
                    tok[0] = ("lit", tok[0][1][1:])
                    tok[-1] = ("lit", tok[-1][1][:-1])
                    tok = [p for p in tok if not (p[0] == "lit" and p[1] == "")]
            if len(tok) == 1:
                kind, val = tok[0]
                argv_items.append(repr(val) if kind == "lit" else f"str({val})")
            elif tok:
                rendered = "".join(
                    val.replace("{", "{{").replace("}", "}}") if kind == "lit" else f"{{{val}}}"
                    for kind, val in tok
                )
                quote = "'" if '"' in rendered and "'" not in rendered else '"'
                if quote == '"' and '"' in rendered:
                    rendered = rendered.replace('"', '\\"')
                elif quote == "'" and "'" in rendered:
                    rendered = rendered.replace("'", "\\'")
                argv_items.append(f"f{quote}{rendered}{quote}")
        if ok and argv_items:
            arg_list = ", ".join(argv_items)
            return (
                f"{indent_str}# Safe process execution without shell interpolation\n"
                f"{indent_str}subprocess.run([{arg_list}], shell=False, check=True)"
            )

    expr_code = _unparse(cmd_node)
    if expr_code.startswith("[") and expr_code.endswith("]"):
        return f"{indent_str}subprocess.run({expr_code}, shell=False, check=True)"
    return (
        f"{indent_str}# Safe process execution: pass discrete args and disable shell=True\n"
        f"{indent_str}subprocess.run(shlex.split({expr_code}) if isinstance({expr_code}, str) else {expr_code}, shell=False, check=True)"
    )


def synthesize_ts_sqli_fix(line_str: str) -> Optional[str]:
    """Convert JS/TS template-literal SQL calls into parameterized queries preserving receiver and vars."""
    indent = line_str[: len(line_str) - len(line_str.lstrip())]
    m = re.search(
        r"([a-zA-Z0-9_$.]+)\.(query|execute|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*`([^`]*)`",
        line_str,
    )
    if not m:
        return None
    recv, method, body = m.group(1), m.group(2), m.group(3)
    vars_found: List[str] = []

    def _repl(match: re.Match) -> str:
        vars_found.append(match.group(1).strip())
        return f"${len(vars_found)}"

    # Remove single quotes immediately wrapping ${var} inside SQL
    normalized = re.sub(r"['\"]\$\{([^}]+)\}['\"]", lambda x: f"${{{x.group(1)}}}", body)
    param_sql = re.sub(r"\$\{([^}]+)\}", _repl, normalized).replace('"', '\\"')
    if not vars_found:
        return None

    prefix = line_str[: m.start()].rstrip()
    prefix_str = f"{prefix} " if prefix else indent
    if method in ("$queryRawUnsafe", "$executeRawUnsafe"):
        safe_m = "$queryRaw" if method == "$queryRawUnsafe" else "$executeRaw"
        return f'{indent}// Safe parameterized Prisma query\n{prefix_str}{recv}.{safe_m}("{param_sql}", {", ".join(vars_found)});'
    return f'{indent}// Safe parameterized SQL query\n{prefix_str}{recv}.{method}("{param_sql}", [{", ".join(vars_found)}]);'


def synthesize_go_sqli_fix(snippet: str, line_str: str) -> Optional[str]:
    """Convert Go fmt.Sprintf SQL calls into parameterized database/sql queries preserving real receiver & args."""
    indent = line_str[: len(line_str) - len(line_str.lstrip())]
    m = re.search(
        r"([a-zA-Z0-9_$.]+)\.(Query|Exec|QueryRow|QueryContext|ExecContext|QueryRowContext)\s*\(\s*(?:([a-zA-Z0-9_]+)\s*,\s*)?fmt\.Sprintf\s*\(\s*([\"'`])(.*?)\4\s*,\s*(.*?)\)\s*\)",
        snippet,
        flags=re.DOTALL,
    )
    if not m:
        return None
    recv, method, ctx_arg, _, sql_tpl, args_raw = m.groups()
    cleaned_sql = re.sub(r"['\"]%[sdvq]['\"]", "?", sql_tpl)
    cleaned_sql = re.sub(r"%[sdvq]", "?", cleaned_sql).replace('"', '\\"')
    ctx_prefix = f"{ctx_arg}, " if ctx_arg else ""
    return f'{indent}// Safe parameterized Go SQL query\n{indent}{recv}.{method}({ctx_prefix}"{cleaned_sql}", {args_raw.strip()})'
