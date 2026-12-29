"""Pure deterministic synthesizer interfaces for `nac_validator explain` (v0.2.0).

This distribution intentionally includes ONLY the deterministic grounded
synthesizer (zero generative backends, zero LLM adapters, zero HTTP/socket
clients, zero GPU usage, 0 EUR, 100 % reproducible).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from .guardrail import VerifiedFact


class AdapterRuntimeError(RuntimeError):
    """Raised when a synthesizer adapter fails unexpectedly and must fall back."""


@dataclass
class CandidateSynthesis:
    """Candidate response produced by a synthesizer prior to guardrail verification."""

    verdict_envelope: Dict[str, Any]
    verified_facts: List[VerifiedFact]
    interpretation: List[str]
    recommendations: List[str]
    limitations: List[str]
    backend_name: str
    selected_claim_ids: Optional[List[str]] = None
    raw_model_output: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class BaseSynthesizerAdapter:
    """Interface implemented by the deterministic synthesizer and unit-test mocks."""

    name: str = "base"

    def synthesize(
        self,
        question: str,
        intent: str,
        scope_status: str,
        verdict_envelope: Dict[str, Any],
        verified_facts: Sequence[VerifiedFact],
        baseline_interpretation: Sequence[str],
        baseline_recommendations: Sequence[str],
        baseline_limitations: Sequence[str],
        available_claim_ids: Sequence[str] = (),
    ) -> CandidateSynthesis:
        raise NotImplementedError


class DeterministicGroundedAdapter(BaseSynthesizerAdapter):
    """Exclusively deterministic template synthesizer (0 EUR / 0 GPU / 0 sockets)."""

    name = "deterministic_grounded"

    def synthesize(
        self,
        question: str,
        intent: str,
        scope_status: str,
        verdict_envelope: Dict[str, Any],
        verified_facts: Sequence[VerifiedFact],
        baseline_interpretation: Sequence[str],
        baseline_recommendations: Sequence[str],
        baseline_limitations: Sequence[str],
        available_claim_ids: Sequence[str] = (),
    ) -> CandidateSynthesis:
        return CandidateSynthesis(
            verdict_envelope=dict(verdict_envelope),
            verified_facts=list(verified_facts),
            interpretation=list(baseline_interpretation),
            recommendations=list(baseline_recommendations),
            limitations=list(baseline_limitations),
            backend_name=self.name,
            selected_claim_ids=list(available_claim_ids),
            metadata={"deterministic": True, "network_invoked": False},
        )
