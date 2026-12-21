"""S1: tool-guided repair that applies only machine-applicable scanner hints."""

import ast
from typing import List, Optional, Sequence

from cryptoaudit.models.finding import Finding, finding_id
from cryptoaudit.models.repair import RepairRequest, RepairResult, RepairStatus, StrategyId
from cryptoaudit.models.scan import Scanner, ScannerIssue, ScanReport
from cryptoaudit.repair.base import RepairStrategy
from cryptoaudit.repair.edits import SourceIndex, TextEdit, apply_edits, edits_overlap, find_call
from cryptoaudit.repair.s2_template import TemplateRepairStrategy
from cryptoaudit.utils.errors import ErrorCode

# Only dispatch deterministic edits on a scanner-confirmed finding.
BANDIT_RULES = {"B324": "CR1", "B305": "CR2", "B311": "CR5"}


class ToolGuidedRepairStrategy(RepairStrategy):
    """Restrict repairs to aligned external diagnostics or machine-applicable fixes."""

    strategy_id = StrategyId.S1

    def __init__(self, scanners: Sequence[Scanner]) -> None:
        self.scanners = list(scanners)

    def _repair(self, request: RepairRequest) -> RepairResult:
        reports: List[ScanReport] = [s.scan_source(request.source, request.module_name) for s in self.scanners]
        available = [r for r in reports if r.available]
        tool_notes = [f"{r.tool}: {'ran' if r.available else 'unavailable - ' + (r.error or '')}" for r in reports]
        if not available:
            return self.failure(
                RepairStatus.NO_REPAIR, "No scanner available to provide guidance", ErrorCode.TOOL_UNAVAILABLE,
                notes=tool_notes,
            )

        tree = ast.parse(request.source)
        index = SourceIndex(request.source)
        hints = sorted(
            (issue for report in available for issue in report.issues),
            key=lambda i: (i.tool, i.rule_id, i.line, i.start_offset or 0),
        )
        confirmed = [
            f for f in request.findings if any(
                h.tool == "bandit" and BANDIT_RULES.get(h.rule_id) == f.rule_id
                and h.line <= f.line <= (h.end_line or h.line) for h in hints
            )
        ]
        if confirmed:
            result = TemplateRepairStrategy().repair(request.model_copy(update={"findings": confirmed}))
            if result.status == RepairStatus.PRODUCED:
                missing = [finding_id(f) for f in request.findings if f not in confirmed]
                return result.model_copy(update={
                    "strategy_id": self.strategy_id,
                    "unrepaired_finding_ids": result.unrepaired_finding_ids + missing,
                    "notes": tool_notes + ["Applied templates to Bandit-confirmed findings"] + result.notes,
                })
        edits: List[TextEdit] = []
        repaired: List[str] = []
        unrepaired: List[str] = []
        notes = list(tool_notes)

        for finding in request.findings:
            fid = finding_id(finding)
            aligned = [h for h in hints if h.line <= finding.line <= (h.end_line or h.line)]
            edit, used = None, None
            for hint in aligned:
                edit = _edit_from_hint(hint, finding, tree, index, request.source)
                if edit is not None and not edits_overlap(edit, edits):
                    used = hint
                    break
                edit = None
            if edit is None or used is None:
                unrepaired.append(fid)
                notes.append(f"{fid}: no machine-applicable hint ({len(aligned)} aligned hint(s))")
                continue
            edits.append(edit)
            repaired.append(fid)
            notes.append(f"{fid}: applied {used.tool}:{used.rule_id}")

        if not edits:
            return self.failure(
                RepairStatus.NOT_APPLICABLE,
                "Scanner guidance offers no machine-applicable fix for these findings",
                unrepaired_finding_ids=unrepaired,
                notes=notes,
            )

        return RepairResult(
            strategy_id=self.strategy_id,
            status=RepairStatus.PRODUCED,
            candidate_code=apply_edits(request.source, edits),
            repaired_finding_ids=repaired,
            unrepaired_finding_ids=unrepaired,
            notes=notes,
        )


def _edit_from_hint(
    hint: ScannerIssue, finding: Finding, tree: ast.AST, index: SourceIndex, source: str
) -> Optional[TextEdit]:
    if (hint.tool == "semgrep" and hint.fix and hint.start_offset is not None and hint.end_offset is not None
            and "usedforsecurity" not in hint.fix):
        encoded = source.encode("utf-8")
        if not 0 <= hint.start_offset < hint.end_offset <= len(encoded):
            return None
        start = len(encoded[: hint.start_offset].decode("utf-8", errors="ignore"))
        end = len(encoded[: hint.end_offset].decode("utf-8", errors="ignore"))
        call = find_call(tree, finding.line, finding.column)
        if call is not None and index.span(call)[0] <= start < end <= index.span(call)[1]:
            return TextEdit(start, end, hint.fix)
    return None
