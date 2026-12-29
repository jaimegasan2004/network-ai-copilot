"""Exclusively deterministic grounded explanation subpackage for nac_validator (v0.2.0).

Contains zero generative/LLM backends and zero network/HTTP client code.
"""

from .claims import (
    ClaimPlanValidationError,
    StructuredClaim,
    VerifiedTemplateRenderer,
    apply_claim_plan,
)
from .cli_explain import run_explain_cli
from .engine import CopilotEngine, CopilotResponse, detect_language
from .evidence_store import (
    EntityWhitelist,
    EvidenceStore,
    ReportIntegrityError,
    ReportSchemaError,
    VerdictEnvelope,
    compute_canonical_result_sha256,
    strict_values_match,
)
from .guardrail import (
    AntiHallucinationGuardrail,
    GuardrailReport,
    GuardrailViolation,
    VerifiedFact,
    detect_prompt_injection,
    scan_report_strings_for_injection,
)
from .synthesizer import (
    AdapterRuntimeError,
    BaseSynthesizerAdapter,
    CandidateSynthesis,
    DeterministicGroundedAdapter,
)

__all__ = [
    "AdapterRuntimeError",
    "AntiHallucinationGuardrail",
    "BaseSynthesizerAdapter",
    "CandidateSynthesis",
    "ClaimPlanValidationError",
    "CopilotEngine",
    "CopilotResponse",
    "DeterministicGroundedAdapter",
    "EntityWhitelist",
    "EvidenceStore",
    "GuardrailReport",
    "GuardrailViolation",
    "ReportIntegrityError",
    "ReportSchemaError",
    "StructuredClaim",
    "VerdictEnvelope",
    "VerifiedFact",
    "VerifiedTemplateRenderer",
    "apply_claim_plan",
    "compute_canonical_result_sha256",
    "detect_language",
    "detect_prompt_injection",
    "run_explain_cli",
    "scan_report_strings_for_injection",
    "strict_values_match",
]
