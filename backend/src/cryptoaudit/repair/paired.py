"""Atomic edits for simple, matched credential and encrypted record codecs."""

import ast
import textwrap
from collections import Counter

from cryptoaudit.repair.edits import SourceIndex, TextEdit


def _body(fn):
    return fn.body[1:] if ast.get_docstring(fn) is not None else fn.body


def _simple(fn, count):
    args = fn.args
    return (not fn.decorator_list and len(args.args) == count
            and not (args.posonlyargs or args.vararg or args.kwarg or args.kwonlyargs)
            and bool(_body(fn)) and _body(fn)[0].lineno > fn.lineno)


def _replace_body(fn, index, code):
    first, last = _body(fn)[0], _body(fn)[-1]
    indent = index.lines[first.lineno - 1][:first.col_offset]
    replacement = textwrap.indent(textwrap.dedent(code).strip(), indent).lstrip()
    return TextEdit(index.span(first)[0], index.span(last)[1], replacement)


def _same(body, code):
    return ast.unparse(ast.Module(body=body, type_ignores=[])) == ast.unparse(ast.parse(code))


def _password_pair(writer, reader, index, iterations):
    if not _simple(writer, 1) or not _simple(reader, 2):
        return
    password = writer.args.args[0].arg
    check, stored = (arg.arg for arg in reader.args.args)
    if {password, check, stored} & {"hashlib", "hmac", "os", "_salt", "_digest", "_record"}:
        return
    call = f"{writer.name}({check})"
    if not any(_same(_body(reader), f"return {expr}") for expr in (
        f"{call} == {stored}", f"{stored} == {call}", f"hmac.compare_digest({call}, {stored})",
        f"hmac.compare_digest({stored}, {call})",
    )):
        return
    body = _body(writer)
    if not isinstance(body[-1], ast.Return):
        return
    result = body[-1].value
    if not isinstance(result, ast.Call) or result.args or result.keywords or not isinstance(result.func, ast.Attribute):
        return
    legacy = result.func.value
    if len(body) == 2 and isinstance(body[0], ast.Assign) and len(body[0].targets) == 1:
        if not isinstance(legacy, ast.Name) or ast.unparse(body[0].targets[0]) != legacy.id:
            return
        legacy = body[0].value
    elif len(body) != 1:
        return
    if not isinstance(legacy, ast.Call) or legacy.keywords:
        return
    api = ast.unparse(legacy.func)
    if api in ("hashlib.md5", "hashlib.sha1") and result.func.attr == "hexdigest" and len(legacy.args) == 1:
        data = legacy.args[0]
        suffix = ".hexdigest()"
    elif api == "hashlib.pbkdf2_hmac" and result.func.attr == "hex" and len(legacy.args) == 4:
        if not all(isinstance(a, (ast.Constant, ast.Name)) for a in (legacy.args[0], *legacy.args[2:])):
            return
        data = legacy.args[1]
        suffix = ".hex()"
    else:
        return
    if ast.unparse(data) not in (f"{password}.encode()", f"{password}.encode('utf-8')"):
        return
    # Skip if a reader parameter or generated local would shadow a legacy constant.
    if any(isinstance(arg, ast.Name) and arg.id in {check, stored, "_record", "_salt", "_digest", "hmac"}
           for arg in legacy.args):
        return
    # Only substitute the password argument, preserving legacy salt and cost expressions.
    old_call = ast.parse(ast.unparse(legacy), mode="eval").body
    old_call.args[0 if suffix == ".hexdigest()" else 1] = ast.parse(f"{check}.encode()", mode="eval").body
    old = ast.unparse(old_call) + suffix
    prefix = f"pbkdf2_sha256${iterations}$"
    return [
        _replace_body(writer, index, f"""
            import os
            _salt = os.urandom(16)
            _digest = hashlib.pbkdf2_hmac("sha256", {password}.encode(), _salt, {iterations})
            return "{prefix}" + _salt.hex() + "$" + _digest.hex()
        """),
        _replace_body(reader, index, f"""
            import hmac
            if not isinstance({stored}, str) or not {stored}.isascii():
                return False
            if "$" not in {stored}:
                return hmac.compare_digest({old}, {stored})
            if not {stored}.startswith("{prefix}"):
                return False
            _record = {stored}.split("$")
            if len(_record) != 4 or len(_record[2]) != 32 or len(_record[3]) != 64:
                return False
            try:
                _salt = bytes.fromhex(_record[2])
            except ValueError:
                return False
            if len(_salt) != 16:
                return False
            _digest = hashlib.pbkdf2_hmac("sha256", {check}.encode(), _salt, {iterations})
            return hmac.compare_digest(_digest.hex(), _record[3])
        """),
    ]


def _cipher_pair(writer, reader, index):
    if not _simple(writer, 2) or not _simple(reader, 2):
        return
    key, plain = (a.arg for a in writer.args.args)
    other_key, data = (a.arg for a in reader.args.args)
    if {key, plain, other_key, data} & {"os", "AESGCM", "_nonce", "_header"}:
        return
    # Match the complete pipeline so custom validation, associated data and side effects survive untouched.
    for node in ast.walk(writer):
        if not isinstance(node, ast.Call) or ast.unparse(node.func) not in ("modes.ECB", "modes.CBC"):
            continue
        mode = ast.unparse(node)
        if not _same(_body(writer), f"""
padder = padding.PKCS7(128).padder()
padded = padder.update({plain}) + padder.finalize()
encryptor = Cipher(algorithms.AES({key}), {mode}).encryptor()
return encryptor.update(padded) + encryptor.finalize()
""") or not _same(_body(reader), f"""
decryptor = Cipher(algorithms.AES({other_key}), {mode}).decryptor()
padded = decryptor.update({data}) + decryptor.finalize()
unpadder = padding.PKCS7(128).unpadder()
return unpadder.update(padded) + unpadder.finalize()
"""):
            continue
        legacy = textwrap.indent(ast.unparse(ast.Module(body=_body(reader), type_ignores=[])), "            ")
        return [
            _replace_body(writer, index, f"""
            import os
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            _header = b"CA-GCM-v1:"
            _nonce = os.urandom(12)
            return _header + _nonce + AESGCM({key}).encrypt(_nonce, {plain}, _header)
            """),
            _replace_body(reader, index, f"""
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            _header = b"CA-GCM-v1:"
            if {data}.startswith(_header):
                if len({data}) < len(_header) + 28:
                    raise ValueError("Truncated encrypted record")
                _nonce = {data}[len(_header):len(_header) + 12]
                return AESGCM({other_key}).decrypt(_nonce, {data}[len(_header) + 12:], _header)
            if not {data} or len({data}) % 16:
                raise ValueError("Invalid legacy record")
{legacy}
            """),
        ]


def paired_edits(tree, findings, index: SourceIndex, iterations: int):
    """Return a map from finding positions to edits shared by both sides of a codec."""
    functions = [fn for fn in tree.body if isinstance(fn, ast.FunctionDef)]
    readers = [fn for fn in functions if _simple(fn, 2)]
    matches = []
    for writer in functions:
        targets = [f for f in findings if writer.lineno <= f.line <= writer.end_lineno]
        if not targets:
            continue
        for reader in readers:
            if reader is writer:
                continue
            if any(f.rule_id in {"CR1", "CR4"} for f in targets):
                edits = _password_pair(writer, reader, index, iterations)
            elif any(f.rule_id in {"CR2", "CR3"} for f in targets):
                edits = _cipher_pair(writer, reader, index)
            else:
                break
            if edits:
                matches.append((writer, reader, edits))

    # Ambiguous readers or writers need a human migration decision.
    counts = Counter(fn.name for writer, reader, _ in matches for fn in (writer, reader))
    pairs = {}
    for writer, reader, edits in matches:
        if counts[writer.name] != 1 or counts[reader.name] != 1:
            continue
        for finding in findings:
            if any(fn.lineno <= finding.line <= fn.end_lineno for fn in (writer, reader)):
                pairs[(finding.line, finding.column)] = edits
    return pairs
