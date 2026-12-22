"""Private AST/token helpers shared strictly among CryptoAudit rules (CR1-CR10)."""

import ast
import io
import re
import tokenize
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from cryptoaudit.analysis.call_analyzer import CallSite

_WORD_RE = re.compile(r"[A-Za-z0-9_]+")

_PLACEHOLDER_VALUES = frozenset(
    {
        "",
        "changeme",
        "change-me",
        "change_me",
        "placeholder",
        "todo",
        "tbd",
        "xxx",
        "xxxx",
        "none",
        "null",
        "example",
        "your-secret",
        "your_secret",
        "your-secret-key",
        "your_secret_key",
        "your-api-key",
        "your_api_key",
        "replace-with-your-key",
        "replace_with_your_key",
    }
)


def strip_inline_comment(source_line: str) -> str:
    """Return source_line with any inline Python comment removed (string-safe)."""
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source_line).readline):
            if tok.type == tokenize.COMMENT:
                return source_line[: tok.start[1]]
        return source_line
    except (tokenize.TokenError, IndentationError):
        in_quote: Optional[str] = None
        escaped = False
        for i, ch in enumerate(source_line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_quote is not None:
                escaped = True
                continue
            if in_quote is not None:
                if ch == in_quote:
                    in_quote = None
            elif ch in ("'", '"'):
                in_quote = ch
            elif ch == "#":
                return source_line[:i]
        return source_line


def tokenize_identifier(identifier: str) -> Tuple[str, ...]:
    """Split snake_case, camelCase, or dotted identifiers into lowercase word tokens."""
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", identifier)
    s2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1)
    return tuple(w.lower() for w in re.split(r"[_\.\-\s]+", s2) if w)


def extract_code_words(source_line: str) -> List[str]:
    """Extract word-like chunks from comment-stripped source code."""
    return _WORD_RE.findall(strip_inline_comment(source_line))


def contains_token_sequence(tokens: Tuple[str, ...], keyword_tokens: Tuple[str, ...]) -> bool:
    """Return True if keyword_tokens appears as a contiguous sequence within tokens."""
    klen = len(keyword_tokens)
    if klen == 0 or klen > len(tokens):
        return False
    return any(tokens[i : i + klen] == keyword_tokens for i in range(len(tokens) - klen + 1))


def is_placeholder_secret(value: Any) -> bool:
    """Return True for obvious placeholder or empty strings/bytes."""
    if isinstance(value, bytes):
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            return len(value) == 0
    elif isinstance(value, str):
        text = value
    else:
        return False
    stripped = text.strip().lower()
    if stripped in _PLACEHOLDER_VALUES:
        return True
    if len(stripped) >= 3 and stripped.startswith("<") and stripped.endswith(">"):
        return True
    return False


def build_import_map(tree: ast.AST) -> Dict[str, str]:
    """Build a local-alias -> fully-qualified-name map from module imports."""
    aliases: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            module = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                asname = alias.asname or alias.name
                aliases[asname] = f"{module}.{alias.name}" if module else alias.name
    return aliases


def _attr_chain(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _attr_chain(node.value)
        if base:
            return f"{base}.{node.attr}"
    return None


def resolve_expr_name(node: ast.AST, imports: Dict[str, str]) -> Optional[str]:
    """Resolve an ast.Name or ast.Attribute chain using imports."""
    if isinstance(node, ast.Name):
        return imports.get(node.id)
    if isinstance(node, ast.Attribute):
        base = _attr_chain(node.value)
        if base:
            root = base.split(".")[0]
            if root in imports:
                remainder = base[len(root) :]
                return f"{imports[root]}{remainder}.{node.attr}"
    return None


def _is_int_not_bool(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def eval_static_expr(node: ast.AST) -> Tuple[bool, Any]:
    """Conservatively evaluate static literal expressions without executing code."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return False, None
        if isinstance(node.value, (bytes, str, int)):
            return True, node.value
        return False, None

    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        ok, val = eval_static_expr(node.operand)
        if ok and _is_int_not_bool(val):
            return True, val if isinstance(node.op, ast.UAdd) else -val
        return False, None

    if isinstance(node, ast.BinOp):
        lok, lval = eval_static_expr(node.left)
        rok, rval = eval_static_expr(node.right)
        if not (lok and rok):
            return False, None
        op = node.op
        if isinstance(op, ast.Add) and type(lval) is type(rval) and isinstance(lval, (bytes, str, int)):
            if isinstance(lval, (bytes, str)) and len(lval) + len(rval) > 8192:
                return False, None
            return True, lval + rval
        if isinstance(op, ast.Mult):
            if _is_int_not_bool(lval) and _is_int_not_bool(rval) and abs(lval) <= 10**9 and abs(rval) <= 10**9:
                return True, lval * rval
            if isinstance(lval, (bytes, str)) and _is_int_not_bool(rval) and 0 <= rval <= 1024 and len(lval) * rval <= 8192:
                return True, lval * rval
            if isinstance(rval, (bytes, str)) and _is_int_not_bool(lval) and 0 <= lval <= 1024 and len(rval) * lval <= 8192:
                return True, lval * rval
        if _is_int_not_bool(lval) and _is_int_not_bool(rval):
            if isinstance(op, ast.Sub):
                return True, lval - rval
            if isinstance(op, ast.FloorDiv) and rval != 0:
                return True, lval // rval
            if isinstance(op, ast.Pow) and 0 <= rval <= 30 and abs(lval) <= 1024:
                return True, lval**rval
            if isinstance(op, ast.LShift) and 0 <= rval <= 30:
                return True, lval << rval
            if isinstance(op, ast.RShift) and 0 <= rval <= 30:
                return True, lval >> rval
            if isinstance(op, ast.BitOr):
                return True, lval | rval
            if isinstance(op, ast.BitAnd):
                return True, lval & rval
            if isinstance(op, ast.BitXor):
                return True, lval ^ rval
        return False, None

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        # bytes.fromhex("...")
        if (
            isinstance(node.func.value, ast.Name)
            and node.func.value.id in ("bytes", "bytearray")
            and node.func.attr == "fromhex"
            and len(node.args) == 1
            and not node.keywords
        ):
            ok, val = eval_static_expr(node.args[0])
            if ok and isinstance(val, str):
                try:
                    return True, bytes.fromhex(val)
                except ValueError:
                    return False, None
        # "...".encode(...)
        if node.func.attr == "encode" and len(node.args) <= 1:
            ok, val = eval_static_expr(node.func.value)
            if ok and isinstance(val, str):
                encoding = "utf-8"
                if len(node.args) == 1:
                    eok, ev = eval_static_expr(node.args[0])
                    if not (eok and isinstance(ev, str)):
                        return False, None
                    encoding = ev
                try:
                    return True, val.encode(encoding)
                except LookupError:
                    return False, None
        # b"...".ljust(n, b"...") / rjust
        if node.func.attr in ("ljust", "rjust") and 1 <= len(node.args) <= 2:
            ok, val = eval_static_expr(node.func.value)
            wok, width = eval_static_expr(node.args[0])
            if ok and wok and isinstance(val, (bytes, str)) and _is_int_not_bool(width) and 0 <= width <= 8192:
                fill = b" " if isinstance(val, bytes) else " "
                if len(node.args) == 2:
                    fok, fv = eval_static_expr(node.args[1])
                    if not (fok and type(fv) is type(val) and len(fv) == 1):
                        return False, None
                    fill = fv
                return True, getattr(val, node.func.attr)(width, fill)

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("bytes", "bytearray"):
        if len(node.args) == 1 and not node.keywords:
            ok, val = eval_static_expr(node.args[0])
            if ok and _is_int_not_bool(val) and 0 <= val <= 1024:
                return True, bytes(val)

    return False, None


def find_innermost_function(
    tree: ast.AST, lineno: int
) -> Optional[Union[ast.FunctionDef, ast.AsyncFunctionDef]]:
    """Return the innermost FunctionDef/AsyncFunctionDef enclosing lineno by AST span."""
    best: Optional[Union[ast.FunctionDef, ast.AsyncFunctionDef]] = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_lineno = node.end_lineno or node.lineno
            if node.lineno <= lineno <= end_lineno:
                if best is None or (end_lineno - node.lineno) < ((best.end_lineno or best.lineno) - best.lineno):
                    best = node
    return best


def _iter_scope_assignments(stmts: List[ast.stmt]) -> List[Tuple[int, int, str, ast.AST]]:
    """Collect (lineno, col, var_name, value_node) for assignments without entering nested defs/classes."""
    found: List[Tuple[int, int, str, ast.AST]] = []

    def walk_block(body: List[ast.stmt]) -> None:
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        found.append((stmt.lineno, stmt.col_offset, target.id, stmt.value))
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                found.append((stmt.lineno, stmt.col_offset, stmt.target.id, stmt.value))
            else:
                for attr in ("body", "orelse", "finalbody"):
                    child_body = getattr(stmt, attr, None)
                    if isinstance(child_body, list):
                        walk_block(child_body)
                if isinstance(stmt, ast.Try):
                    for handler in stmt.handlers:
                        walk_block(handler.body)
                if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                    for case in stmt.cases:
                        walk_block(case.body)

    walk_block(stmts)
    found.sort(key=lambda item: (item[0], item[1]))
    return found


def _function_params(func_node: Union[ast.FunctionDef, ast.AsyncFunctionDef]) -> Set[str]:
    args_obj = func_node.args
    params = {arg.arg for arg in args_obj.posonlyargs + args_obj.args + args_obj.kwonlyargs}
    if args_obj.vararg:
        params.add(args_obj.vararg.arg)
    if args_obj.kwarg:
        params.add(args_obj.kwarg.arg)
    return params


def resolve_local_or_module_constant(
    node: ast.AST, call_site: CallSite, tree: ast.AST
) -> Tuple[bool, Any]:
    """
    Scope-aware static value resolver for CR1-CR10.

    - Resolves literal and simple static expressions (`b"..." * 16`, `bytes.fromhex(...)`, `100 * 10`).
    - Resolves local assignments (`Assign` and `AnnAssign`) in source order inside the
      innermost enclosing function (located by AST span, never by bare function name).
    - Respects function parameters (never contaminated by unrelated functions).
    - Falls back to top-level module `Assign` and `AnnAssign` statements.
    """
    ok, val = eval_static_expr(node)
    if ok:
        return True, val

    if not isinstance(node, ast.Name):
        return False, None

    var_name = node.id
    func_node = find_innermost_function(tree, call_site.lineno)
    if func_node is not None:
        local_val: Optional[ast.AST] = None
        for lineno, _col, name, val_node in _iter_scope_assignments(func_node.body):
            if lineno <= call_site.lineno and name == var_name:
                local_val = val_node
        if local_val is not None:
            return eval_static_expr(local_val)
        if var_name in _function_params(func_node):
            return False, None

    if isinstance(tree, ast.Module):
        module_val: Optional[ast.AST] = None
        for _lineno, _col, name, val_node in _iter_scope_assignments(tree.body):
            if name == var_name:
                module_val = val_node
        if module_val is not None:
            return eval_static_expr(module_val)

    return False, None
