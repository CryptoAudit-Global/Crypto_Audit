"""CR7 Rule: Insecure TLS/SSL Configuration detection."""

import ast
from typing import List, Optional

from cryptoaudit.analysis.ast_parser import ASTParseResult
from cryptoaudit.analysis.call_analyzer import CallSite
from cryptoaudit.models.analysis import RuleConfig
from cryptoaudit.models.enums import Confidence
from cryptoaudit.models.finding import Finding
from cryptoaudit.rules._helpers import build_import_map, resolve_expr_name
from cryptoaudit.rules.base import BaseRule

_REQUESTS_APIS = frozenset(
    {
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "requests.patch",
        "requests.head",
        "requests.options",
        "requests.request",
        "requests.api.request",
    }
)

_HTTPX_CALL_APIS = frozenset(
    {
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.delete",
        "httpx.patch",
        "httpx.head",
        "httpx.options",
        "httpx.request",
        "httpx.stream",
        "httpx.Client",
        "httpx.AsyncClient",
    }
)

_DEPRECATED_SSL_PROTOCOLS = frozenset(
    {
        "ssl.PROTOCOL_SSLv2",
        "ssl.PROTOCOL_SSLv3",
        "ssl.PROTOCOL_SSLv23",
        "ssl.PROTOCOL_TLSv1",
        "ssl.PROTOCOL_TLSv1_1",
    }
)

_CERT_NONE_NAMES = frozenset({"ssl.CERT_NONE", "CERT_NONE"})


def _is_false_literal(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


class CR7Rule(BaseRule):
    """Detects disabled TLS/SSL verification, CERT_NONE, disabled hostname checks, and deprecated protocols."""

    def __init__(self, config: RuleConfig) -> None:
        super().__init__(config)

    def _finding(
        self,
        parse_result: ASTParseResult,
        lineno: int,
        col: int,
        matched_api: str,
        explanation: str,
    ) -> Finding:
        return Finding(
            rule_id=self.config.rule_id,
            category=self.config.category,
            severity=self.config.severity,
            confidence=Confidence.HIGH,
            file=parse_result.file_path,
            line=lineno,
            column=col,
            matched_api=matched_api,
            evidence=parse_result.get_line_content(lineno).strip(),
            explanation=explanation,
            remediation=self.config.remediation,
            analyzer_version="0.1.0",
            rule_version=self.config.rule_version,
        )

    def evaluate_module(self, parse_result: ASTParseResult) -> List[Finding]:
        """Scan module AST for SSL context attribute mutations (`verify_mode`, `check_hostname`, `verify`)."""
        findings: List[Finding] = []
        tree = parse_result.tree
        imports = build_import_map(tree)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if not isinstance(target, ast.Attribute):
                    continue
                # ctx.verify_mode = ssl.CERT_NONE
                if target.attr == "verify_mode":
                    resolved_val = resolve_expr_name(node.value, imports)
                    is_cert_none = resolved_val == "ssl.CERT_NONE" or (
                        isinstance(node.value, ast.Constant) and node.value.value == 0 and not isinstance(node.value.value, bool)
                    )
                    if is_cert_none:
                        findings.append(
                            self._finding(
                                parse_result,
                                node.lineno,
                                node.col_offset,
                                "ssl.CERT_NONE",
                                "TLS certificate verification disabled via verify_mode = ssl.CERT_NONE.",
                            )
                        )
                # ctx.check_hostname = False
                elif target.attr == "check_hostname" and _is_false_literal(node.value):
                    findings.append(
                        self._finding(
                            parse_result,
                            node.lineno,
                            node.col_offset,
                            "check_hostname=False",
                            "TLS hostname verification disabled via check_hostname = False.",
                        )
                    )
                # session.verify = False
                elif target.attr == "verify" and _is_false_literal(node.value):
                    findings.append(
                        self._finding(
                            parse_result,
                            node.lineno,
                            node.col_offset,
                            "verify=False",
                            "TLS certificate verification disabled via verify = False.",
                        )
                    )

        return findings

    def evaluate(self, call_site: CallSite, parse_result: ASTParseResult) -> List[Finding]:
        findings: List[Finding] = []
        resolved = call_site.resolved_name
        imports = build_import_map(parse_result.tree)

        # 1. requests.*(..., verify=False) / httpx.*(..., verify=False)
        if resolved in _REQUESTS_APIS | _HTTPX_CALL_APIS:
            verify_node = call_site.keywords.get("verify")
            if _is_false_literal(verify_node):
                findings.append(
                    self._finding(
                        parse_result,
                        call_site.lineno,
                        call_site.col_offset,
                        resolved,
                        f"TLS certificate verification disabled (verify=False) in '{resolved}'.",
                    )
                )

        # 2. ssl._create_unverified_context()
        elif resolved == "ssl._create_unverified_context":
            findings.append(
                self._finding(
                    parse_result,
                    call_site.lineno,
                    call_site.col_offset,
                    resolved,
                    "Unverified SSL context created with 'ssl._create_unverified_context()'.",
                )
            )

        # 3. ssl.SSLContext(ssl.PROTOCOL_TLSv1 / PROTOCOL_SSLv3 / ...)
        elif resolved == "ssl.SSLContext":
            proto_node = call_site.keywords.get("protocol") or (call_site.args[0] if call_site.args else None)
            if proto_node is not None:
                proto_resolved = resolve_expr_name(proto_node, imports)
                if proto_resolved in _DEPRECATED_SSL_PROTOCOLS:
                    findings.append(
                        self._finding(
                            parse_result,
                            call_site.lineno,
                            call_site.col_offset,
                            f"{resolved}({proto_resolved})",
                            f"Deprecated TLS/SSL protocol '{proto_resolved}' passed to '{resolved}'.",
                        )
                    )

        # 4. ssl.wrap_socket(..., ssl_version=..., cert_reqs=ssl.CERT_NONE)
        elif resolved == "ssl.wrap_socket":
            ver_node = call_site.keywords.get("ssl_version")
            if ver_node is not None:
                ver_resolved = resolve_expr_name(ver_node, imports)
                if ver_resolved in _DEPRECATED_SSL_PROTOCOLS:
                    findings.append(
                        self._finding(
                            parse_result,
                            call_site.lineno,
                            call_site.col_offset,
                            f"{resolved}(ssl_version={ver_resolved})",
                            f"Deprecated TLS/SSL protocol '{ver_resolved}' used in '{resolved}'.",
                        )
                    )
            cr_node = call_site.keywords.get("cert_reqs")
            if cr_node is not None and resolve_expr_name(cr_node, imports) == "ssl.CERT_NONE":
                findings.append(
                    self._finding(
                        parse_result,
                        call_site.lineno,
                        call_site.col_offset,
                        f"{resolved}(cert_reqs=ssl.CERT_NONE)",
                        f"TLS certificate verification disabled in '{resolved}' via cert_reqs=ssl.CERT_NONE.",
                    )
                )

        # 5. urllib3 PoolManager / HTTPSConnectionPool cert_reqs='CERT_NONE' or ssl.CERT_NONE
        elif resolved.startswith("urllib3."):
            cr_node = call_site.keywords.get("cert_reqs")
            if cr_node is not None:
                is_none = (
                    (isinstance(cr_node, ast.Constant) and cr_node.value == "CERT_NONE")
                    or resolve_expr_name(cr_node, imports) in _CERT_NONE_NAMES
                )
                if is_none:
                    findings.append(
                        self._finding(
                            parse_result,
                            call_site.lineno,
                            call_site.col_offset,
                            resolved,
                            f"TLS certificate verification disabled (cert_reqs=CERT_NONE) in '{resolved}'.",
                        )
                    )

        # 6. Attribute assignments (verify_mode=ssl.CERT_NONE, check_hostname=False, session.verify=False)
        findings.extend(self.evaluate_module(parse_result))
        return findings
