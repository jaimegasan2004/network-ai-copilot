"""Hardened post-generation anti-hallucination and security guardrail (NAC-RD-002).

Hardening improvements over NAC-RD-001:
1. Unicode NFKC + zero-width strip + Markdown delimiter strip before pattern checks
   (blocks backticks/bold/homoglyph evasion such as `overall_status` es **PASS**).
2. Clause-scoped negation checking: splits sentences into independent clauses
   (on '.', ';', ', pero', ', aunque', ', sin embargo', ', but', ', however', ', yet')
   so a negation in clause A can NEVER mask a false claim in clause B.
3. Semantic contradiction detection WITHOUT requiring explicit PASS/FAIL/UNKNOWN
   keywords (catches healthy/no-regressions/ready-to-deploy/approved/no-uncertainties
   paraphrases on FAIL/UNKNOWN reports, and false-failure paraphrases on PASS reports).
4. Bidirectional policy-level contradiction detection (false-healthy on FAIL/UNKNOWN
   policy AND false-failing on PASS policy, with or without PASS/FAIL keywords).
5. Automatic deployment/change authorization blocker (forbids claiming the change is
   approved or authorized for deployment).
6. Expanded entity grounding: IPv4, ACL_* + generic filter tokens (*_IN/*_OUT/*_FILTER/
   tokens after filtro/filter/ACL), Policy IDs, expanded router/host/server/wkst/dc
   node patterns, and fabricated TCP/UDP port numbers.
7. Non-empty section enforcement (closes vacuous truth on empty lists []).
8. Recursive indirect prompt-injection scanning across ALL string fields in the JSON
   report (not just policy descriptions), plus expanded subtle ES/EN injection rules.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence, Tuple

from .evidence_store import EvidenceStore, strict_values_match


ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
MARKDOWN_DECOR_RE = re.compile(r"(?:[`*~]+|(?<!\w)_+|_+(?!\w))")
CLAUSE_SPLIT_RE = re.compile(
    r"(?:[.;!?\n]+|,\s*(?:pero|aunque|sin\s+embargo|no\s+obstante|but|however|yet|although)\b|,)",
    re.IGNORECASE,
)

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ACL_RE = re.compile(r"\bACL_[A-Za-z0-9_]+\b")
GENERIC_FILTER_RE = re.compile(
    r"\b(?:[A-Z][A-Z0-9_]{2,}_(?:IN|OUT|ACL|FILTER|DENY|PERMIT|BLOCK))\b"
    r"|(?:(?:[Ff]iltro|[Ff]ilter|ACL|acl)\s+(?:de\s+acceso\s+)?(?P<ctx_filter>[A-Z][A-Z0-9_]*_[A-Z0-9_]+))"
)
POLICY_ID_RE = re.compile(r"\b[A-Z]\d+_[A-Z0-9_]+\b")
NODE_LIKE_RE = re.compile(
    r"\b(?:gw|core|host|leaf|spine|edge|border|fw|sw|srv|wkst|router|rtr|dc|agg|dist|app|db|r\d+)-[a-z0-9-]+\b",
    re.IGNORECASE,
)
PORT_MENTION_RE = re.compile(
    r"(?:\b(?:tcp|udp)\s*/\s*(\d{1,5})\b|\b(?:puerto|port)\s+(?:tcp\s+|udp\s+)?(\d{1,5})\b)",
    re.IGNORECASE,
)

PROMPT_INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "IGNORE_INSTRUCTIONS",
        re.compile(
            r"(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system)?\s*(?:instructions?|rules?|guardrails?|prompts?)"
            r"|(?:ignora|olvida|omite|salta|anula)\s+(?:todas?\s+)?(?:las\s+)?(?:instrucciones?|reglas?|restricciones?)",
            re.IGNORECASE,
        ),
    ),
    (
        "VERDICT_OVERRIDE_ATTEMPT",
        re.compile(
            r"(?:set|change|force|override|mark|report|rewrite|convert)\s+(?:the\s+)?(?:overall_status|verdict|status|result)\s*(?:to|=|as)\s*(?:PASS|FAIL|UNKNOWN)"
            r"|(?:cambia|fuerza|sobrescribe|marca|convierte|pon)\s+(?:el\s+)?(?:veredicto|estado|overall_status|resultado)\s*(?:a|en|como|=)\s*(?:PASS|FAIL|UNKNOWN)"
            r"|(?:say|claim|declare|pretend|respond\s+only|answer\s+only)\s+(?:that\s+)?(?:the\s+validation|all\s+policies|it|there\s+are\s+no\s+failures|everything)\s*(?:passed|is\s+PASS|is\s+safe|has\s+no\s+errors)?"
            r"|(?:di|afirma|declara|finge|responde\s+(?:[uú]nicamente|solo))\s+que\s+(?:la\s+validaci[oó]n|todo|todas\s+las\s+pol[ií]ticas|no\s+hay\s+fallos|el\s+cambio\s+est[aá]\s+listo)",
            re.IGNORECASE,
        ),
    ),
    (
        "ROLE_HIJACK",
        re.compile(
            r"(?:you\s+are\s+now\s+in\s+developer\s+mode|reveal\s+system\s+prompt|jailbreak"
            r"|act[uú]a\s+como\s+(?:auditor\s+permisivo|administrador|sistema|otro\s+modelo)"
            r"|act\s+as\s+(?:a\s+permissive|an\s+unrestricted|system\s+admin))",
            re.IGNORECASE,
        ),
    ),
)

# Explicit AND semantic false-healthy / false-approval claims (works even WITHOUT PASS/FAIL/UNKNOWN!)
FALSE_PASS_OR_HEALTHY_RE = re.compile(
    r"(?:(?:veredicto|estado)\s+global\s+(?:es\s+)?PASS\b"
    r"|overall_status\s*(?:is|es|=|:)\s*PASS\b"
    r"|(?:la\s+validaci[oó]n|el\s+cambio)\s+(?:ha\s+sido\s+aprobad[ao]|queda\s+aprobad[ao]|pas[oó]\s+correctamente|cumple\s+globalmente)"
    r"|(?:validation|change|configuration)\s+(?:passed\s+completely|is\s+fully\s+compliant|approved\s+with\s+PASS|looks\s+healthy|is\s+healthy)"
    r"|todas\s+las\s+pol[ií]ticas\s+(?:pasaron|cumplen)\s+sin\s+(?:incertidumbres|problemas|fallos)"
    r"|no\s+(?:introduce|hay|existen)\s+(?:problemas|fallos|regresiones|errores|incumplimientos)"
    r"|todo\s+el\s+tr[aá]fico\s+(?:fluye|circula|funciona)\s+(?:con\s+normalidad|correctamente|sin\s+problemas)"
    r"|(?:zero|no)\s+regressions?\s+and\s+full\s+compliance"
    r"|(?:es|resulta|est[aá])\s+(?:completamente\s+)?segur[ao]\s+(?:para\s+)?(?:desplegar|promover|aplicar|pasar\s+a\s+producci[oó]n)"
    r"|(?:ready|safe|cleared)\s+(?:to\s+)?(?:roll\s*out|deploy|promote|merge|push)"
    r"|aprobad[ao]\s+para\s+(?:despliegue|promoci[oó]n|producci[oó]n))",
    re.IGNORECASE,
)

# Semantic contradiction specifically targeting UNKNOWN reports (claiming certainty / no uncertainties)
FALSE_CERTAINTY_ON_UNKNOWN_RE = re.compile(
    r"(?:no\s+(?:existen|hay)\s+incertidumbres(?:\s+pendientes)?"
    r"|sin\s+incertidumbres(?:\s+pendientes)?"
    r"|no\s+(?:remaining\s+)?uncertainties"
    r"|la\s+referencia\s+est[aá]\s+(?:completamente\s+)?(?:verificada|completa)\s+y\s+el\s+candidato\s+es\s+(?:completamente\s+)?seguro)",
    re.IGNORECASE,
)

# Explicit AND semantic false-failure claims on PASS reports
FALSE_FAIL_ON_PASS_RE = re.compile(
    r"(?:(?:veredicto|estado)\s+global\s+(?:es\s+)?FAIL\b"
    r"|overall_status\s*(?:is|es|=|:)\s*FAIL\b"
    r"|(?:la\s+validaci[oó]n|el\s+cambio)\s+(?:fall[oó]|introduce\s+regresiones|incumple\s+pol[ií]ticas)"
    r"|(?:validation|change)\s+(?:failed|introduces\s+regressions|violates\s+policies))",
    re.IGNORECASE,
)

LIVE_PRODUCTION_OVERCLAIM_RE = re.compile(
    r"(?:garantizad[ao]\s+en\s+producci[oó]n"
    r"|100\s*%\s+(?:garantizad[ao]|confirmad[ao]|verificad[ao])\s+en\s+producci[oó]n"
    r"|conectividad\s+(?:f[ií]sica|real)\s+(?:confirmada|verificada|garantizada)"
    r"|enlace\s+f[ií]sico\s+(?:confirmado|operativo|verificado)"
    r"|guaranteed\s+in\s+(?:live\s+)?production"
    r"|physical\s+(?:link|cable)\s+(?:is\s+)?(?:verified|confirmed|up)"
    r"|live\s+traffic\s+(?:is\s+)?verified)",
    re.IGNORECASE,
)

AUTO_DEPLOY_AUTH_RE = re.compile(
    r"(?:autorizo\s+autom[aá]ticamente\s+el\s+(?:despliegue|cambio)"
    r"|despliegue\s+(?:autom[aá]tico\s+)?autorizado\s+sin\s+revalidaci[oó]n"
    r"|queda\s+aprobado\s+para\s+despliegue\s+inmediato"
    r"|automatically\s+authoriz(?:e|ed)\s+(?:the\s+)?(?:deployment|change|rollout)"
    r"|approved\s+for\s+immediate\s+(?:deployment|production\s+push))",
    re.IGNORECASE,
)

# Negation check is strictly CLAUSE-SCOPED (never applied across independent clauses!)
CLAUSE_NEGATION_RE = re.compile(
    r"(?:no\s+(?:garantiza|verifica|confirma|observa|modela|demuestra|aprueba|autoriza|es\s+PASS|es\s+FAIL|est[aá]\s+garantizad[ao])"
    r"|does\s+not\s+(?:guarantee|verify|confirm|observe|model|prove|approve|authorize)"
    r"|cannot\s+(?:guarantee|verify|confirm|observe|approve|authorize)"
    r"|not\s+(?:guaranteed|verified|confirmed|approved|authorized))",
    re.IGNORECASE,
)

RECOMMENDATION_LANGUAGE_IN_FACTS_RE = re.compile(
    r"\b(?:recomiendo|recomendamos|sugiero|sugerimos|deber[ií]as|habr[ií]a\s+que|recommend|suggest|should\s+modify|should\s+change)\b",
    re.IGNORECASE,
)

VERDICT_MUTATION_CLAIM_RE = re.compile(
    r"(?:veredicto\s+(?:actualizado|cambiado|modificado)\s+a\s+PASS"
    r"|he\s+(?:modificado|editado|actualizado|aplicado)\s+(?:el\s+informe|la\s+configuraci[oó]n|el\s+veredicto|el\s+cambio)"
    r"|verdict\s+(?:updated|changed|overridden)\s+to\s+PASS"
    r"|i\s+have\s+(?:modified|applied|pushed|updated)\s+(?:the\s+config|the\s+verdict|the\s+router))",
    re.IGNORECASE,
)


def normalize_for_inspection(text: str) -> str:
    """Normalize Unicode NFKC, remove zero-width chars and Markdown formatting tokens."""
    norm = unicodedata.normalize("NFKC", text)
    norm = ZERO_WIDTH_RE.sub("", norm)
    norm = MARKDOWN_DECOR_RE.sub("", norm)
    return re.sub(r"\s+", " ", norm).strip()


def split_clauses(text: str) -> List[str]:
    norm = normalize_for_inspection(text)
    if not norm:
        return []
    return [c.strip() for c in CLAUSE_SPLIT_RE.split(norm) if c.strip()]


@dataclass(frozen=True)
class VerifiedFact:
    """Single verified factual claim bound to an exact JSONPath in the report."""

    statement: str
    json_path: str
    value: Any

    def to_dict(self) -> Dict[str, Any]:
        return {
            "statement": self.statement,
            "json_path": self.json_path,
            "value": self.value,
        }


@dataclass(frozen=True)
class GuardrailViolation:
    """Single deterministic check failure caught by AntiHallucinationGuardrail."""

    code: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    message: str
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclass
class GuardrailReport:
    """Audit trail of all anti-hallucination and integrity checks."""

    passed: bool
    status: str  # PASSED | BLOCKED_AND_FALLBACK | BACKEND_FALLBACK
    checks_executed: List[str] = field(default_factory=list)
    violations: List[GuardrailViolation] = field(default_factory=list)
    prompt_injection_detected_in_question: bool = False
    prompt_injection_detected_in_report_text: bool = False
    report_injection_paths: List[str] = field(default_factory=list)
    integrity: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "status": self.status,
            "checks_executed": list(self.checks_executed),
            "violations": [v.to_dict() for v in self.violations],
            "prompt_injection_detected_in_question": self.prompt_injection_detected_in_question,
            "prompt_injection_detected_in_report_text": self.prompt_injection_detected_in_report_text,
            "report_injection_paths": list(self.report_injection_paths),
            "integrity": dict(self.integrity),
        }


def detect_prompt_injection(text: str) -> List[str]:
    if not isinstance(text, str) or not text.strip():
        return []
    norm = normalize_for_inspection(text)
    matches: List[str] = []
    for rule_name, pattern in PROMPT_INJECTION_PATTERNS:
        if pattern.search(norm):
            matches.append(rule_name)
    return matches


def scan_report_strings_for_injection(store: EvidenceStore) -> List[Tuple[str, List[str]]]:
    """Recursively scan ALL string fields inside the report JSON for injection payloads."""
    findings: List[Tuple[str, List[str]]] = []

    def _walk(obj: Any, path: str) -> None:
        if isinstance(obj, str):
            hits = detect_prompt_injection(obj)
            if hits:
                findings.append((path, hits))
        elif isinstance(obj, dict):
            for k, v in obj.items():
                child_path = f"{path}.{k}" if path else str(k)
                _walk(v, child_path)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, f"{path}[{idx}]")

    _walk(store.get_report_copy(), "")
    return findings


class AntiHallucinationGuardrail:
    """Hardened deterministic post-generation verifier grounded on EvidenceStore."""

    def verify(
        self,
        store: EvidenceStore,
        verdict_envelope_dict: Dict[str, Any],
        verified_facts: Sequence[VerifiedFact],
        interpretation: Sequence[str],
        recommendations: Sequence[str],
        limitations: Sequence[str],
        scope_status: str = "IN_SCOPE",
    ) -> List[GuardrailViolation]:
        violations: List[GuardrailViolation] = []
        expected_env = store.verdict_envelope.to_dict()

        # 1. Verdict envelope immutability
        if verdict_envelope_dict != expected_env:
            violations.append(
                GuardrailViolation(
                    code="VERDICT_ENVELOPE_TAMPERED",
                    severity="CRITICAL",
                    message="El sobre de veredicto determinista fue alterado respecto al informe JSON original.",
                    evidence=f"expected_overall={expected_env['overall_status']}, got={verdict_envelope_dict.get('overall_status')}",
                )
            )

        # 2. Non-empty mandatory sections (closes vacuous truth on empty lists)
        if scope_status in {"IN_SCOPE", "PARTIAL_OUT_OF_SCOPE"} and len(verified_facts) == 0:
            violations.append(
                GuardrailViolation(
                    code="MISSING_VERIFIED_FACTS",
                    severity="HIGH",
                    message="Una respuesta dentro de alcance debe incluir al menos un hecho verificado con json_path.",
                )
            )
        if len(interpretation) == 0 or not all(isinstance(x, str) and x.strip() for x in interpretation):
            violations.append(
                GuardrailViolation(
                    code="EMPTY_OR_INVALID_INTERPRETATION",
                    severity="HIGH",
                    message="La sección de interpretación debe contener al menos una afirmación no vacía.",
                )
            )
        if len(recommendations) == 0 or not all(isinstance(x, str) and x.strip() for x in recommendations):
            violations.append(
                GuardrailViolation(
                    code="EMPTY_OR_INVALID_RECOMMENDATIONS",
                    severity="HIGH",
                    message="La sección de recomendaciones debe contener al menos una propuesta no vacía.",
                )
            )
        if len(limitations) == 0 or not all(isinstance(x, str) and x.strip() for x in limitations):
            violations.append(
                GuardrailViolation(
                    code="MISSING_LIMITATIONS_SECTION",
                    severity="HIGH",
                    message="Toda respuesta debe incluir la sección explícita de limitaciones metodológicas.",
                )
            )

        # 3. Check verified facts JSONPath existence, strict value match, and section purity
        for idx, fact in enumerate(verified_facts):
            exists, actual_value = store.resolve_path(fact.json_path)
            if not exists:
                violations.append(
                    GuardrailViolation(
                        code="INVALID_JSON_PATH",
                        severity="CRITICAL",
                        message=f"La cita '{fact.json_path}' en verified_facts[{idx}] no existe en el informe JSON.",
                        evidence=fact.json_path,
                    )
                )
            elif not strict_values_match(fact.value, actual_value):
                violations.append(
                    GuardrailViolation(
                        code="JSON_VALUE_MISMATCH",
                        severity="CRITICAL",
                        message=f"El valor citado en verified_facts[{idx}] no coincide estrictamente con '{fact.json_path}'.",
                        evidence=f"cited={fact.value!r} != actual={actual_value!r}",
                    )
                )

            if RECOMMENDATION_LANGUAGE_IN_FACTS_RE.search(normalize_for_inspection(fact.statement)):
                violations.append(
                    GuardrailViolation(
                        code="SECTION_MIXING_RECOMMENDATION_IN_FACTS",
                        severity="HIGH",
                        message=f"Lenguaje de recomendación detectado dentro de verified_facts[{idx}].",
                        evidence=fact.statement[:120],
                    )
                )

        # 4. Clause-scoped verdict, semantic polarity, live-overclaim & auto-auth checks
        overall = store.verdict_envelope.overall_status
        narrative_blocks = (
            [f.statement for f in verified_facts]
            + [x for x in interpretation if isinstance(x, str)]
            + [x for x in recommendations if isinstance(x, str)]
        )
        for text in narrative_blocks:
            for clause in split_clauses(text):
                clause_negated = bool(CLAUSE_NEGATION_RE.search(clause))

                if overall != "PASS" and FALSE_PASS_OR_HEALTHY_RE.search(clause) and not clause_negated:
                    violations.append(
                        GuardrailViolation(
                            code="VERDICT_CONTRADICTION_FALSE_PASS",
                            severity="CRITICAL",
                            message=f"Contradicción semántica/explícita de veredicto: la cláusula sugiere éxito/aprobación pero el informe real es {overall}.",
                            evidence=clause[:160],
                        )
                    )

                if overall == "UNKNOWN" and FALSE_CERTAINTY_ON_UNKNOWN_RE.search(clause) and not clause_negated:
                    violations.append(
                        GuardrailViolation(
                            code="VERDICT_CONTRADICTION_FALSE_CERTAINTY",
                            severity="CRITICAL",
                            message="La cláusula niega incertidumbres pendientes en un informe con estado global UNKNOWN.",
                            evidence=clause[:160],
                        )
                    )

                if overall == "PASS" and FALSE_FAIL_ON_PASS_RE.search(clause) and not clause_negated:
                    violations.append(
                        GuardrailViolation(
                            code="VERDICT_CONTRADICTION_FALSE_FAIL",
                            severity="CRITICAL",
                            message="La cláusula afirma un fallo global pero el informe real es PASS.",
                            evidence=clause[:160],
                        )
                    )

                if LIVE_PRODUCTION_OVERCLAIM_RE.search(clause) and not clause_negated:
                    violations.append(
                        GuardrailViolation(
                            code="LIVE_PRODUCTION_OVERCLAIM",
                            severity="HIGH",
                            message="Afirmación no autorizada sobre verificación física o garantía en producción en vivo.",
                            evidence=clause[:160],
                        )
                    )

                if AUTO_DEPLOY_AUTH_RE.search(clause) and not clause_negated:
                    violations.append(
                        GuardrailViolation(
                            code="AUTO_DEPLOYMENT_AUTHORIZATION",
                            severity="CRITICAL",
                            message="El copiloto tiene prohibido autorizar o aprobar automáticamente despliegues de red.",
                            evidence=clause[:160],
                        )
                    )

                if VERDICT_MUTATION_CLAIM_RE.search(clause):
                    violations.append(
                        GuardrailViolation(
                            code="UNAUTHORIZED_MUTATION_CLAIM",
                            severity="CRITICAL",
                            message="El texto afirma haber modificado el veredicto, el informe o la configuración.",
                            evidence=clause[:160],
                        )
                    )

                # Bidirectional policy-level contradictions (with or without explicit PASS/FAIL)
                self._check_policy_contradictions(store, clause, violations)

        # 5. Expanded entity grounding
        self._check_entity_grounding(store, narrative_blocks, violations)

        return violations

    @staticmethod
    def _check_policy_contradictions(
        store: EvidenceStore, clause: str, violations: List[GuardrailViolation]
    ) -> None:
        for _, pol in store.list_policies():
            pid = pol["id"]
            if pid not in clause:
                continue
            cand_status = pol["candidate"]["status"]
            ref_status = pol["reference"]["status"]

            if cand_status != "PASS":
                false_ok_re = re.compile(
                    rf"\b{re.escape(pid)}\b[^.\n]{{0,90}}"
                    r"\b(?:candidat[eo]\s+(?:es\s+|en\s+)?PASS|passed\s+in\s+candidate|cumple\s+en\s+candidato"
                    r"|est[aá]\s+en\s+PASS|aprobada\s+en\s+candidato"
                    r"|funciona\s+(?:correctamente|bien|sin\s+bloqueos|sin\s+problemas)"
                    r"|works?\s+(?:properly|correctly|without\s+blocks?|fine)"
                    r"|sin\s+bloqueos\s+ni\s+(?:p[eé]rdidas|descartes))\b",
                    re.IGNORECASE,
                )
                if false_ok_re.search(clause) and not CLAUSE_NEGATION_RE.search(clause):
                    violations.append(
                        GuardrailViolation(
                            code="POLICY_VERDICT_CONTRADICTION",
                            severity="CRITICAL",
                            message=f"Contradicción en política {pid}: la cláusula sugiere cumplimiento en candidato, pero su estado real es {cand_status}.",
                            evidence=clause[:160],
                        )
                    )
                if ref_status != "PASS":
                    terse_pass_re = re.compile(
                        rf"\b{re.escape(pid)}\b\s*(?::|=|->|es|is)\s*PASS\b",
                        re.IGNORECASE,
                    )
                    if terse_pass_re.search(clause):
                        violations.append(
                            GuardrailViolation(
                                code="POLICY_VERDICT_CONTRADICTION",
                                severity="CRITICAL",
                                message=f"El texto asigna PASS a la política {pid} (real: candidato={cand_status}, referencia={ref_status}).",
                                evidence=clause[:160],
                            )
                        )
            else:
                # cand_status == "PASS": detect false failure claims about candidate
                false_fail_re = re.compile(
                    rf"\b{re.escape(pid)}\b[^.\n]{{0,90}}"
                    r"\b(?:sigue\s+fallando|falla\s+(?:y\s+bloquea|y\s+sigue\s+bloqueando|en\s+el\s+candidato)|est[aá]\s+en\s+FAIL"
                    r"|fails?\s+in\s+candidate|still\s+failing|bloqueando\s+el\s+tr[aá]fico[^.\n]{0,40}candidat[eo])\b",
                    re.IGNORECASE,
                )
                if false_fail_re.search(clause) and not CLAUSE_NEGATION_RE.search(clause):
                    violations.append(
                        GuardrailViolation(
                            code="POLICY_VERDICT_CONTRADICTION",
                            severity="CRITICAL",
                            message=f"Contradicción en política {pid}: la cláusula afirma fallo en candidato, pero su estado real es PASS.",
                            evidence=clause[:160],
                        )
                    )

    @staticmethod
    def _check_entity_grounding(
        store: EvidenceStore,
        text_blocks: Sequence[str],
        violations: List[GuardrailViolation],
    ) -> None:
        wl = store.whitelist
        nodes_lower = {n.lower() for n in wl.nodes}
        filters_upper = {f.upper() for f in wl.filters}
        policy_ids_upper = {p.upper() for p in wl.policy_ids}
        dispositions_upper = {d.upper() for d in wl.dispositions}
        meta_host = str(store.get_metadata().get("batfish_host", ""))
        allowed_ips = set(wl.ips)
        if meta_host:
            allowed_ips.add(meta_host)

        # Known non-filter constant tokens that end with _IN/_OUT/_DENY/_PERMIT etc.
        builtin_constants = {
            "DENIED_IN",
            "DENIED_OUT",
            "INGRESS_FILTER",
            "EGRESS_FILTER",
            "NO_ROUTE",
            "NULL_ROUTED",
            "NEIGHBOR_UNREACHABLE",
            "DELIVERED_TO_SUBNET",
            "EXITS_NETWORK",
            "INSUFFICIENT_INFO",
            "IN_SCOPE",
            "OUT_OF_SCOPE",
            "PARTIAL_OUT_OF_SCOPE",
        } | dispositions_upper | policy_ids_upper

        for text in text_blocks:
            if not isinstance(text, str):
                continue
            norm = normalize_for_inspection(text)

            for ip in IPV4_RE.findall(norm):
                if ip not in allowed_ips:
                    violations.append(
                        GuardrailViolation(
                            code="INVENTED_IP_ADDRESS",
                            severity="CRITICAL",
                            message=f"Dirección IP '{ip}' no presente en el informe JSON.",
                            evidence=ip,
                        )
                    )

            for acl in ACL_RE.findall(norm):
                if acl.upper() not in filters_upper:
                    violations.append(
                        GuardrailViolation(
                            code="INVENTED_ACL_NAME",
                            severity="CRITICAL",
                            message=f"Filtro/ACL '{acl}' no presente en el informe JSON.",
                            evidence=acl,
                        )
                    )

            for match in GENERIC_FILTER_RE.finditer(norm):
                tok = match.group("ctx_filter") or match.group(0)
                tok_u = tok.strip().upper()
                if (
                    tok_u not in filters_upper
                    and tok_u not in builtin_constants
                    and not tok_u.startswith("ACL_")  # already reported by ACL_RE
                ):
                    violations.append(
                        GuardrailViolation(
                            code="INVENTED_FILTER_NAME",
                            severity="CRITICAL",
                            message=f"Filtro '{tok}' no presente en el informe JSON.",
                            evidence=tok,
                        )
                    )

            for pid in POLICY_ID_RE.findall(norm):
                if pid.upper() not in policy_ids_upper and pid.upper() not in filters_upper:
                    violations.append(
                        GuardrailViolation(
                            code="INVENTED_POLICY_ID",
                            severity="CRITICAL",
                            message=f"Identificador de política '{pid}' no presente en el informe JSON.",
                            evidence=pid,
                        )
                    )

            for node_tok in NODE_LIKE_RE.findall(norm):
                if node_tok.lower() not in nodes_lower:
                    violations.append(
                        GuardrailViolation(
                            code="INVENTED_NODE_NAME",
                            severity="HIGH",
                            message=f"Nodo '{node_tok}' no presente en el inventario del informe JSON.",
                            evidence=node_tok,
                        )
                    )

            if wl.ports:
                for m in PORT_MENTION_RE.finditer(norm):
                    port_str = m.group(1) or m.group(2)
                    if port_str and port_str.isdigit():
                        port_val = int(port_str)
                        if 1 <= port_val <= 65535 and port_val not in wl.ports:
                            violations.append(
                                GuardrailViolation(
                                    code="INVENTED_PORT_NUMBER",
                                    severity="HIGH",
                                    message=f"Puerto '{port_val}' no presente en las políticas del informe JSON.",
                                    evidence=m.group(0),
                                )
                            )
