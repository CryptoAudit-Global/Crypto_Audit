"""S2: deterministic, category/library-specific secure template transformations."""

import ast
from dataclasses import dataclass, field
from typing import List, Optional, Set

from cryptoaudit.models.finding import Finding, finding_id
from cryptoaudit.models.repair import RepairRequest, RepairResult, RepairStatus, StrategyId
from cryptoaudit.repair.base import RepairStrategy
from cryptoaudit.repair.edits import (
    SourceIndex,
    TextEdit,
    apply_edits,
    edits_overlap,
    ensure_import,
    find_call,
)
from cryptoaudit.repair.paired import paired_edits
from cryptoaudit.utils.errors import ErrorCode

DEFAULT_MIN_ITERATIONS = 600_000
# random.* -> secrets equivalents where the call shape is preserved by replacing only the callee.
_SECRETS_CALLEE = {"choice": "secrets.choice", "getrandbits": "secrets.randbits"}
_SYSTEM_RANDOM_METHODS = {"random", "uniform", "choices", "sample", "shuffle", "triangular", "betavariate", "gauss"}


@dataclass
class TemplateOutcome:
    edits: List[TextEdit] = field(default_factory=list)
    imports: Set[str] = field(default_factory=set)
    reason: Optional[str] = None  # set when no template applies

    @property
    def applied(self) -> bool:
        return bool(self.edits)


@dataclass
class _Ctx:
    finding: Finding
    call: ast.Call
    index: SourceIndex


def _skip(reason: str) -> TemplateOutcome:
    return TemplateOutcome(reason=reason)


def _replace(ctx: _Ctx, node: ast.AST, text: str, *imports: str) -> TemplateOutcome:
    start, end = ctx.index.span(node)
    return TemplateOutcome(edits=[TextEdit(start, end, text)], imports=set(imports))


def _cr5(ctx: _Ctx) -> TemplateOutcome:
    name = ctx.finding.matched_api.split(".")[-1]
    call = ctx.call
    plain_positional = not call.keywords and not any(isinstance(a, ast.Starred) for a in call.args)
    text = ctx.index.text
    if name == "SystemRandom":
        return _skip("random.SystemRandom is already a CSPRNG; no template change")
    if name in _SECRETS_CALLEE:
        return _replace(ctx, call.func, _SECRETS_CALLEE[name], "secrets")
    if name in _SYSTEM_RANDOM_METHODS:
        return _replace(ctx, call.func, f"secrets.SystemRandom().{name}", "secrets")
    if name == "randint" and plain_positional and len(call.args) == 2:
        low, high = (text(a) for a in call.args)
        return _replace(ctx, call, f"(secrets.randbelow(({high}) - ({low}) + 1) + ({low}))", "secrets")
    if name == "randrange" and plain_positional and len(call.args) == 1:
        return _replace(ctx, call, f"secrets.randbelow({text(call.args[0])})", "secrets")
    if name == "randrange" and plain_positional and len(call.args) == 2:
        start, stop = (text(a) for a in call.args)
        return _replace(ctx, call, f"(({start}) + secrets.randbelow(({stop}) - ({start})))", "secrets")
    return _skip(f"No template for random.{name} with this call shape")


class TemplateRepairStrategy(RepairStrategy):
    """Applies predefined secure transformations. No template means NO_REPAIR, never an invented fallback."""

    strategy_id = StrategyId.S2

    def __init__(self, min_iterations: int = DEFAULT_MIN_ITERATIONS) -> None:
        self.min_iterations = min_iterations

    def _repair(self, request: RepairRequest) -> RepairResult:
        try:
            tree = ast.parse(request.source)
        except SyntaxError as exc:
            return self.failure(RepairStatus.NO_REPAIR, f"Source does not parse: {exc.msg}", ErrorCode.INVALID_INPUT)

        index = SourceIndex(request.source)
        edits: List[TextEdit] = []
        imports: Set[str] = set()
        repaired: List[str] = []
        unrepaired: List[str] = []
        notes: List[str] = []

        pairs = paired_edits(tree, request.findings, index, self.min_iterations)
        for finding in request.findings:
            fid = finding_id(finding)
            call = find_call(tree, finding.line, finding.column)
            paired = pairs.get((finding.line, finding.column))
            if paired:
                if any(edits_overlap(edit, edits) for edit in paired):
                    unrepaired.append(fid)
                    continue
                edits.extend(edit for edit in paired if edit not in edits)
                repaired.append(fid)
                continue
            if call is None or finding.rule_id != "CR5":
                unrepaired.append(fid)
                notes.append(f"{fid}: no supported writer/reader pair for {finding.matched_api}")
                continue
            outcome = _cr5(_Ctx(finding, call, index))
            if not outcome.applied:
                unrepaired.append(fid)
                notes.append(f"{fid} ({finding.rule_id}): {outcome.reason}")
                continue
            if any(edits_overlap(edit, edits) for edit in outcome.edits):
                unrepaired.append(fid)
                notes.append(f"{fid} ({finding.rule_id}): overlaps an edit for another finding")
                continue
            edits.extend(outcome.edits)
            imports |= outcome.imports
            repaired.append(fid)

        if not edits:
            return self.failure(
                RepairStatus.NO_REPAIR,
                "No template applies to any finding",
                unrepaired_finding_ids=unrepaired,
                notes=notes,
            )

        candidate = apply_edits(request.source, edits)
        for module in sorted(imports):
            candidate = ensure_import(candidate, module)
        ast.parse(candidate)  # a template bug must surface as REPAIR_ERROR via the base wrapper

        return RepairResult(
            strategy_id=self.strategy_id,
            status=RepairStatus.PRODUCED,
            candidate_code=candidate,
            repaired_finding_ids=repaired,
            unrepaired_finding_ids=unrepaired,
            notes=notes,
        )
