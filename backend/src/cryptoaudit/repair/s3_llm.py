"""S3: single-shot local LLM repair strategy."""

from cryptoaudit.llm.budget import module_budget
from cryptoaudit.llm.client import DEFAULT_MODEL, LLMClient
from cryptoaudit.llm.schemas import LLMRequest
from cryptoaudit.models.finding import finding_id
from cryptoaudit.models.repair import (
    GenerationMetadata,
    RepairRequest,
    RepairResult,
    RepairStatus,
    StrategyId,
)
from cryptoaudit.repair.base import RepairStrategy
from cryptoaudit.repair.parser import DEFAULT_MAX_CODE_CHARS, OutputParseError, parse_llm_output
from cryptoaudit.repair.prompt_builder import render_prompt
from cryptoaudit.utils.errors import CryptoAuditError, ErrorCode


class LLMRepairStrategy(RepairStrategy):
    """
    One prompt, one generation, one strict parse. There is no retry and no feedback
    from validation: the LLM's output is recorded as-is and judged elsewhere.
    """

    strategy_id = StrategyId.S3
    prompt_id = "s3_v3"

    def __init__(
        self,
        client: LLMClient,
        model: str = DEFAULT_MODEL,
        temperature: float = 0.0,
        seed: int = 0,
        max_tokens: int = 8192,
        max_code_chars: int = DEFAULT_MAX_CODE_CHARS,
        num_ctx: int = 8192,
    ) -> None:
        self.client = client
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self.max_tokens = max_tokens
        self.max_code_chars = max_code_chars
        self.num_ctx = num_ctx

    def _repair(self, request: RepairRequest) -> RepairResult:
        prompt = render_prompt(request, self.prompt_id)
        # A routing client reports the context window of the backend it will use.
        context_window = getattr(self.client, "context_window", None)
        num_ctx = (context_window() if callable(context_window) else None) or self.num_ctx
        budget = module_budget(f"{prompt.system}\n{prompt.user}", request.source, num_ctx)
        metadata = GenerationMetadata(
            model=self.model,
            prompt_version=prompt.version,
            prompt_hash=prompt.prompt_hash,
            temperature=self.temperature,
            seed=self.seed,
            max_tokens=budget.num_predict(self.max_tokens),
            num_ctx=num_ctx,
        )
        if not budget.fits:
            # Never send a prompt the model server would silently truncate.
            return self.failure(
                RepairStatus.NO_REPAIR,
                f"File too large for the model context: about {budget.prompt_tokens} prompt + {budget.answer_tokens} "
                f"answer tokens exceed the model context of {num_ctx} tokens (raise CRYPTOAUDIT_LLM_NUM_CTX if GPU memory allows)",
                ErrorCode.LIMIT_EXCEEDED,
                generation=metadata,
            )
        llm_request = LLMRequest(
            model=self.model,
            system=prompt.system,
            prompt=prompt.user,
            temperature=self.temperature,
            seed=self.seed,
            max_tokens=metadata.max_tokens,
            num_ctx=num_ctx,
        )
        try:
            response = self.client.generate(llm_request)
        except CryptoAuditError as exc:
            return self.failure(RepairStatus.NO_REPAIR, exc.message, exc.code, generation=metadata)

        metadata = metadata.model_copy(
            update={
                "raw_output": response.text,
                "model_digest": response.model_digest,
                "model": response.model or metadata.model,
                "provider": response.provider,
            }
        )
        all_ids = [finding_id(f) for f in request.findings]
        try:
            code = parse_llm_output(response.text, self.max_code_chars)
        except OutputParseError as exc:
            return self.failure(
                RepairStatus.PARSE_ERROR, str(exc), unrepaired_finding_ids=all_ids, generation=metadata
            )

        return RepairResult(
            strategy_id=self.strategy_id,
            status=RepairStatus.PRODUCED,
            candidate_code=code,
            repaired_finding_ids=all_ids,
            notes=["LLM output is an unvalidated candidate; repaired_finding_ids are the targeted findings"],
            generation=metadata,
        )
