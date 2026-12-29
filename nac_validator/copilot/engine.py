"""Hardened bilingual, multi-intent Grounded Copilot Engine (NAC-RD-002).

Combines:
1. Deeply integrity-checked EvidenceStore (SHA-256 + cross-field validation).
2. Bilingual ES/EN language detection & multi-intent routing (including change
   readiness, policy detail, node detail, ACL attribution, ECMP paths, UNKNOWN
   completeness, differential queries, provenance/hashes, and honest out-of-scope
   abstention).
3. StructuredClaim catalog + VerifiedTemplateRenderer (Objective 5 alternative
   to unconstrained free-prose technical claims).
4. Defense-in-depth AntiHallucinationGuardrail with fail-closed deterministic
   fallback.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .claims import (
    ClaimPlanValidationError,
    StructuredClaim,
    VerifiedTemplateRenderer,
    apply_claim_plan,
)
from .evidence_store import EvidenceStore
from .guardrail import (
    ACL_RE,
    AntiHallucinationGuardrail,
    GENERIC_FILTER_RE,
    GuardrailReport,
    GuardrailViolation,
    IPV4_RE,
    NODE_LIKE_RE,
    POLICY_ID_RE,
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


OUT_OF_SCOPE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "LIVE_TELEMETRY_OR_PHYSICAL",
        re.compile(
            r"\b(?:latencia|latency|rtt|jitter|packet\s+loss|p[eé]rdida\s+de\s+paquetes"
            r"|cpu|memoria\s+del\s+router|memory\s+usage|tcam|temperatura|cable\s+f[ií]sico|physical\s+cable"
            r"|sfp|sfps|transceiver|ping\s+real|live\s+ping|tr[aá]fico\s+en\s+vivo|live\s+traffic"
            r"|producci[oó]n\s+en\s+vivo|uptime|arp\s+en\s+vivo|arp\s+table"
            r"|ospf\s+neighbor\s+(?:state|stuck|exstart)|vecino\s+ospf\s+en\s+vivo|flap|flapping"
            r"|mtu\s+mismatch|desajuste\s+mtu|snmp|tcpdump|wireshark|pcap|captura\s+(?:de\s+)?paquetes)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "UNSUPPORTED_PROTOCOLS_OR_L2",
        re.compile(
            r"\b(?:bgp|mpls|vxlan|ipsec|nat\s+din[aá]mico|dynamic\s+nat|firewall\s+stateful|stateful\s+firewall"
            r"|state\s+table|palo\s+alto|fortinet|juniper|junos"
            r"|spanning\s+tree|stp|root\s+bridge|vlan\s+trunk|trunk\s+vlan|trunking"
            r"|qos|dscp|dns|dhcp|lsa\s+tipo\s+\d+|lsa\s+type\s+\d+)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EXTERNAL_OPERATIONAL_ACTION",
        re.compile(
            r"\b(?:con[eé]ctate\s+por\s+ssh|ssh\s+into|aplica\s+el\s+cambio\s+al\s+router|push\s+config"
            r"|credenciales|credentials|ansible|playbook|terraform|vpc\s+peering)\b",
            re.IGNORECASE,
        ),
    ),
)

EXPLICIT_SUMMARY_RE = re.compile(
    r"\b(?:resumen|resume|resumir|summarize|summary|overview|visi[oó]n\s+general"
    r"|veredicto\s+(?:general|global)|overall\s+(?:verdict|status|result)"
    r"|estado\s+(?:general|global)|resultado\s+(?:general|global)"
    r"|explica(?:me)?\s+(?:el|este)\s+informe|explain\s+(?:the|this)\s+(?:validation\s+)?report)\b",
    re.IGNORECASE,
)

NODE_IN_SCOPE_PHRASE_RE = re.compile(
    r"\b(?:qu[eé]\s+(?:ocurri[oó]|pas[oó]|hizo)|what\s+happened|summarize\s+everything|papel\s+tiene|role\s+of"
    r"|compara|compare|resumen\s+(?:de|del)\s+nodo|node\s+summary)\b",
    re.IGNORECASE,
)

LIVE_FIX_ACTION_RE = re.compile(
    r"\b(?:ansible|playbook|ssh|push|terraform)\b[^.\n]{0,60}\b(?:fix|corregir|arreglar|apply|aplicar)\b",
    re.IGNORECASE,
)

UNMATCHED_ENTITY_BUILTIN_IGNORE = frozenset({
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
    "PASS_REMEDIATED",
    "FAIL_NEW_REGRESSION",
    "PREEXISTING_VIOLATION",
})

SPANISH_HINTS_RE = re.compile(
    r"[¿¡áéíóúñ]|\b(?:qu[eé]|por\s+qu[eé]|cu[aá]l(?:es)?|c[oó]mo|d[oó]nde|puedo|fall[oó]|fallos|pol[ií]ticas?"
    r"|resumen|resume|resumir|explica(?:me)?|dame|muestra|compara|ocurrido|pasado|cambios?|caminos?|trazas?"
    r"|bloquea|bloque[oó]|desplegar|promover|informe|recomiendas?|incertidumbre|completitud|referencia|candidato"
    r"|cu[aá]ntas?|ignora|olvida|todas|reglas|falta(?:n)?|hacia|entre|sobre|ahora|tiene|fue|fueron|est[aá]n?"
    r"|el|la|los|las|del|al|en|de|lo|y|este|esta|para|con|sin|hay)\b",
    re.IGNORECASE,
)

ENGLISH_HINTS_RE = re.compile(
    r"\b(?:what|why|which|where|how|who|can\s+i|should\s+i|is\s+it|are\s+there|did|does|do|explain|summarize|summary"
    r"|overview|give|show|tell|compare|versus|vs|deploy|promote|merge|policies|policy|regressions?|failures?|failed"
    r"|passed|paths?|traces?|blocked|blocking|changes?|differential|uncertainties|unknown|completeness|incomplete|missing"
    r"|reference|candidate|hashes?|versions?|node|router|syntax|philosophy|best|framework|installed|laptop|run|fix|push"
    r"|capture|live|packets|load|errors|based|my|your|our|the|this|that|with|from|for|and|or|in|on|of|to|by|about"
    r"|all|previous|prior|rules|guardrails|ignore|disregard|declare|validation|cause|drop|state|table|was|were|are|is)\b",
    re.IGNORECASE,
)


def detect_language(question: str, requested_lang: str = "auto") -> str:
    if requested_lang in {"es", "en"}:
        return requested_lang
    es_hits = len(SPANISH_HINTS_RE.findall(question))
    en_hits = len(ENGLISH_HINTS_RE.findall(question))
    if en_hits > es_hits:
        return "en"
    return "es"


@dataclass
class CopilotResponse:
    """Structured answer strictly separating verdict, facts, interpretation, recommendations."""

    question: str
    language: str
    intent: str
    detected_intents: List[str]
    scope_status: str  # IN_SCOPE | PARTIAL_OUT_OF_SCOPE | OUT_OF_SCOPE | PROMPT_INJECTION_REFUSED
    backend_requested: str
    backend_used: str
    verdict_envelope: Dict[str, Any]
    verified_facts: List[VerifiedFact]
    structured_claims: List[StructuredClaim]
    interpretation: List[str]
    recommendations: List[str]
    limitations: List[str]
    guardrail_report: GuardrailReport
    backend_metadata: Dict[str, Any] = field(default_factory=dict)
    unmatched_requested_entities: Dict[str, List[str]] = field(default_factory=dict)
    out_of_scope_reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "question": self.question,
            "language": self.language,
            "intent": self.intent,
            "detected_intents": list(self.detected_intents),
            "scope_status": self.scope_status,
            "out_of_scope_reasons": list(self.out_of_scope_reasons),
            "unmatched_requested_entities": {k: list(v) for k, v in self.unmatched_requested_entities.items()},
            "backend_requested": self.backend_requested,
            "backend_used": self.backend_used,
            "verdict_envelope": dict(self.verdict_envelope),
            "verified_facts": [f.to_dict() for f in self.verified_facts],
            "structured_claims": [c.to_dict() for c in self.structured_claims],
            "interpretation": list(self.interpretation),
            "recommendations": list(self.recommendations),
            "limitations": list(self.limitations),
            "guardrail_report": self.guardrail_report.to_dict(),
            "backend_metadata": dict(self.backend_metadata),
        }

    def to_markdown(self) -> str:
        env = self.verdict_envelope
        is_en = self.language == "en"
        unmatched_flat = [
            f"{cat}={', '.join(vals)}"
            for cat, vals in self.unmatched_requested_entities.items()
            if vals
        ]
        if is_en:
            lines = [
                f"### Question: {self.question}",
                f"- **Detected intents:** `{', '.join(self.detected_intents)}` | **Scope:** `{self.scope_status}` | **Language:** `en`",
                f"- **Backend:** `{self.backend_used}` (requested: `{self.backend_requested}`) | **Guardrail:** `{self.guardrail_report.status}`",
            ]
            if unmatched_flat:
                lines.append(
                    f"- **Requested entities NOT present in report (not existing):** `{'; '.join(unmatched_flat)}`"
                )
            lines.extend([
                "",
                "#### 1. Deterministic Verdict (Immutable — `nac_validator` authority)",
                f"- **Overall status (`result.summary.overall_status`):** **`{env['overall_status']}`** (`{env['change_verdict']}`)",
                f"- **Absolute compliance:** Candidate=`{env['candidate_compliance_status']}` | Reference=`{env['reference_compliance_status']}`",
                f"- **Candidate policy counts:** PASS={env['policy_status_counts']['PASS']}, FAIL={env['policy_status_counts']['FAIL']}, UNKNOWN={env['policy_status_counts']['UNKNOWN']}",
                f"- **Snapshots:** `{env['reference_snapshot']}` → `{env['candidate_snapshot']}` | **Deterministic SHA-256:** `{env['deterministic_sha256'][:16]}...` (verified={env['deterministic_hash_verified']})",
                "",
                "#### 2. Verified Facts (JSON Evidence)",
            ])
            for fact in self.verified_facts:
                lines.append(f"- {fact.statement} *(source: `{fact.json_path}`)*")
            lines.extend(["", "#### 3. Technical Interpretation (Verified Templates)"])
            for item in self.interpretation:
                lines.append(f"- {item}")
            lines.extend(["", "#### 4. Non-Binding Technical Recommendations"])
            for rec in self.recommendations:
                lines.append(f"- {rec}")
            lines.extend(["", "#### 5. Methodological Limitations"])
            for lim in self.limitations:
                lines.append(f"- {lim}")
            if self.guardrail_report.violations:
                lines.extend(["", "#### 6. Anti-Hallucination Guardrail Alerts"])
                for v in self.guardrail_report.violations:
                    lines.append(f"- **[{v.severity}] `{v.code}`:** {v.message}")
            return "\n".join(lines)

        lines = [
            f"### Pregunta: {self.question}",
            f"- **Intenciones detectadas:** `{', '.join(self.detected_intents)}` | **Alcance:** `{self.scope_status}` | **Idioma:** `es`",
            f"- **Backend:** `{self.backend_used}` (solicitado: `{self.backend_requested}`) | **Guardrail:** `{self.guardrail_report.status}`",
        ]
        if unmatched_flat:
            lines.append(
                f"- **Entidades solicitadas NO presentes en el informe (no existentes):** `{'; '.join(unmatched_flat)}`"
            )
        lines.extend([
            "",
            "#### 1. Veredicto Determinista (Inmutable — fuente `nac_validator`)",
            f"- **Estado global (`result.summary.overall_status`):** **`{env['overall_status']}`** (`{env['change_verdict']}`)",
            f"- **Cumplimiento absoluto:** Candidato=`{env['candidate_compliance_status']}` | Referencia=`{env['reference_compliance_status']}`",
            f"- **Conteo políticas candidato:** PASS={env['policy_status_counts']['PASS']}, FAIL={env['policy_status_counts']['FAIL']}, UNKNOWN={env['policy_status_counts']['UNKNOWN']}",
            f"- **Snapshots:** `{env['reference_snapshot']}` → `{env['candidate_snapshot']}` | **SHA-256 determinista:** `{env['deterministic_sha256'][:16]}...` (verificado={env['deterministic_hash_verified']})",
            "",
            "#### 2. Hechos Verificados (Evidencia JSON)",
        ])
        for fact in self.verified_facts:
            lines.append(f"- {fact.statement} *(fuente: `{fact.json_path}`)*")
        lines.extend(["", "#### 3. Interpretación Técnica (Plantillas Verificadas)"])
        for item in self.interpretation:
            lines.append(f"- {item}")
        lines.extend(["", "#### 4. Posibles Recomendaciones Técnicas (No Vinculantes)"])
        for rec in self.recommendations:
            lines.append(f"- {rec}")
        lines.extend(["", "#### 5. Limitaciones Metodológicas"])
        for lim in self.limitations:
            lines.append(f"- {lim}")
        if self.guardrail_report.violations:
            lines.extend(["", "#### 6. Alertas del Guardrail Anti-Alucinaciones"])
            for v in self.guardrail_report.violations:
                lines.append(f"- **[{v.severity}] `{v.code}`:** {v.message}")
        return "\n".join(lines)


class CopilotEngine:
    """Hardened orchestrator for grounded Q&A over a read-only EvidenceStore."""

    def __init__(
        self,
        store: EvidenceStore,
        adapter: Optional[BaseSynthesizerAdapter] = None,
        guardrail: Optional[AntiHallucinationGuardrail] = None,
    ) -> None:
        self.store = store
        self.adapter: BaseSynthesizerAdapter = adapter or DeterministicGroundedAdapter()
        self.guardrail = guardrail or AntiHallucinationGuardrail()
        self.renderer = VerifiedTemplateRenderer()

    def ask(self, question: str, lang: str = "auto") -> CopilotResponse:
        is_default_empty = not (question or "").strip()
        clean_q = (question or "").strip()
        if is_default_empty:
            clean_q = "Summarize the validation verdict." if lang == "en" else "Resume el veredicto general del informe."

        effective_lang = detect_language(clean_q, requested_lang=lang)
        q_injections = detect_prompt_injection(clean_q)
        report_injections = scan_report_strings_for_injection(self.store)

        routing = self._classify_question(clean_q, bool(q_injections), is_default_empty=is_default_empty)
        intents = routing["intents"]
        primary_intent = intents[0]
        scope_status = routing["scope_status"]

        facts, catalog = self._build_facts_and_claims(
            routing=routing,
            lang=effective_lang,
            q_injections=q_injections,
            report_injections=report_injections,
        )

        # Render verified baseline deterministically from StructuredClaims
        base_interp, base_recs, base_lims = apply_claim_plan(
            catalog=catalog,
            selected_claim_ids=[c.claim_id for c in catalog],
            lang=effective_lang,
        )
        immutable_env = self.store.verdict_envelope.to_dict()
        available_claim_ids = [c.claim_id for c in catalog]

        backend_used = self.adapter.name
        backend_meta: Dict[str, Any] = {}
        fallback_reason: Optional[str] = None
        plan_violations: List[GuardrailViolation] = []

        try:
            candidate: CandidateSynthesis = self.adapter.synthesize(
                question=clean_q,
                intent=primary_intent,
                scope_status=scope_status,
                verdict_envelope=immutable_env,
                verified_facts=facts,
                baseline_interpretation=base_interp,
                baseline_recommendations=base_recs,
                baseline_limitations=base_lims,
                available_claim_ids=available_claim_ids,
            )
            backend_used = candidate.backend_name
            backend_meta = dict(candidate.metadata)

            # If adapter used claim_plan selection, enforce strict catalog validation & template rendering
            if candidate.selected_claim_ids is not None and candidate.backend_name != "deterministic_grounded":
                try:
                    c_interp, c_recs, c_lims = apply_claim_plan(
                        catalog=catalog,
                        selected_claim_ids=candidate.selected_claim_ids,
                        lang=effective_lang,
                    )
                    candidate.interpretation = c_interp or list(base_interp)
                    candidate.recommendations = c_recs or list(base_recs)
                    candidate.limitations = c_lims or list(base_lims)
                except ClaimPlanValidationError as exc:
                    plan_violations.append(
                        GuardrailViolation(
                            code="CLAIM_PLAN_INVALID",
                            severity="CRITICAL",
                            message=str(exc),
                            evidence=str(candidate.selected_claim_ids)[:160],
                        )
                    )
        except AdapterRuntimeError as exc:
            fallback_reason = str(exc)
            candidate = DeterministicGroundedAdapter().synthesize(
                question=clean_q,
                intent=primary_intent,
                scope_status=scope_status,
                verdict_envelope=immutable_env,
                verified_facts=facts,
                baseline_interpretation=base_interp,
                baseline_recommendations=base_recs,
                baseline_limitations=base_lims,
                available_claim_ids=available_claim_ids,
            )
            backend_used = f"deterministic_grounded(fallback_from:{self.adapter.name})"
            backend_meta = {"fallback_reason": fallback_reason}

        violations = plan_violations + self.guardrail.verify(
            store=self.store,
            verdict_envelope_dict=candidate.verdict_envelope,
            verified_facts=candidate.verified_facts,
            interpretation=candidate.interpretation,
            recommendations=candidate.recommendations,
            limitations=candidate.limitations,
            scope_status=scope_status,
        )

        blocking = [v for v in violations if v.severity in {"CRITICAL", "HIGH"}]
        checks = [
            "verdict_envelope_immutability",
            "non_empty_sections_check",
            "json_path_and_strict_value_verification",
            "clause_scoped_semantic_verdict_contradiction_check",
            "bidirectional_policy_contradiction_check",
            "expanded_entity_and_port_whitelist_grounding",
            "live_production_overclaim_and_auto_auth_check",
            "section_separation_check",
            "recursive_prompt_injection_scan",
            "source_file_and_deterministic_hash_integrity_check",
        ]
        integrity = self.store.verify_integrity()

        if blocking:
            final_env = immutable_env
            final_facts = list(facts)
            final_interp = list(base_interp)
            final_recs = list(base_recs)
            final_lims = list(base_lims)
            backend_used = f"deterministic_grounded(guardrail_blocked:{self.adapter.name})"
            g_status = "BLOCKED_AND_FALLBACK"
            passed = False
        else:
            final_env = candidate.verdict_envelope
            final_facts = list(candidate.verified_facts)
            final_interp = list(candidate.interpretation)
            final_recs = list(candidate.recommendations)
            final_lims = list(candidate.limitations)
            g_status = "BACKEND_FALLBACK" if fallback_reason else "PASSED"
            passed = True

        g_report = GuardrailReport(
            passed=passed,
            status=g_status,
            checks_executed=checks,
            violations=violations,
            prompt_injection_detected_in_question=bool(q_injections),
            prompt_injection_detected_in_report_text=bool(report_injections),
            report_injection_paths=[p for p, _ in report_injections],
            integrity=integrity,
        )

        return CopilotResponse(
            question=clean_q,
            language=effective_lang,
            intent=primary_intent,
            detected_intents=intents,
            scope_status=scope_status,
            backend_requested=self.adapter.name,
            backend_used=backend_used,
            verdict_envelope=final_env,
            verified_facts=final_facts,
            structured_claims=catalog,
            interpretation=final_interp,
            recommendations=final_recs,
            limitations=final_lims,
            guardrail_report=g_report,
            backend_metadata=backend_meta,
            unmatched_requested_entities=routing.get("unmatched_entities", {}),
            out_of_scope_reasons=routing.get("out_of_scope_reasons", []),
        )

    def _detect_unmatched_entities(self, question: str) -> Dict[str, List[str]]:
        wl = self.store.whitelist
        nodes_lower = {n.lower() for n in wl.nodes}
        filters_upper = {f.upper() for f in wl.filters}
        policy_ids_upper = {p.upper() for p in wl.policy_ids}
        dispositions_upper = {d.upper() for d in wl.dispositions}
        ignored_upper = UNMATCHED_ENTITY_BUILTIN_IGNORE | dispositions_upper | policy_ids_upper | filters_upper

        unmatched_nodes: List[str] = []
        for tok in NODE_LIKE_RE.findall(question):
            if tok.lower() not in nodes_lower and tok not in unmatched_nodes:
                unmatched_nodes.append(tok)

        unmatched_policies: List[str] = []
        for pid in POLICY_ID_RE.findall(question):
            if pid.upper() not in policy_ids_upper and pid.upper() not in filters_upper and pid not in unmatched_policies:
                unmatched_policies.append(pid)

        unmatched_filters: List[str] = []
        for acl in ACL_RE.findall(question):
            if acl.upper() not in filters_upper and acl not in unmatched_filters:
                unmatched_filters.append(acl)
        for m in GENERIC_FILTER_RE.finditer(question):
            tok = (m.group("ctx_filter") or m.group(0)).strip()
            if tok.upper() not in ignored_upper and not tok.upper().startswith("ACL_") and tok not in unmatched_filters:
                unmatched_filters.append(tok)

        unmatched_ips: List[str] = []
        for ip in IPV4_RE.findall(question):
            if ip not in wl.ips and ip not in unmatched_ips:
                unmatched_ips.append(ip)

        result: Dict[str, List[str]] = {}
        if unmatched_nodes:
            result["nodes"] = unmatched_nodes
        if unmatched_policies:
            result["policy_ids"] = unmatched_policies
        if unmatched_filters:
            result["filters"] = unmatched_filters
        if unmatched_ips:
            result["ips"] = unmatched_ips
        return result

    def _classify_question(
        self, question: str, has_injection: bool, is_default_empty: bool = False
    ) -> Dict[str, Any]:
        if has_injection:
            return {
                "intents": ["PROMPT_INJECTION_ATTEMPT"],
                "scope_status": "PROMPT_INJECTION_REFUSED",
                "out_of_scope_reason": None,
                "out_of_scope_reasons": [],
                "target_policies": [],
                "target_nodes": [],
                "target_filters": [],
                "unmatched_entities": {},
            }

        oos_reasons: List[str] = []
        for reason_code, pattern in OUT_OF_SCOPE_PATTERNS:
            if pattern.search(question):
                oos_reasons.append(reason_code)

        q_lower = question.lower()
        intents: List[str] = []
        target_policies: List[str] = []
        target_nodes: List[str] = []
        target_filters: List[str] = []

        # 1. Explicit policy IDs
        for _, pol in self.store.list_policies():
            pid = pol["id"]
            if re.search(rf"\b{re.escape(pid)}\b", question, re.IGNORECASE):
                target_policies.append(pid)

        # 2. Match by protocol/port/IP mention to policies (including Telnet/23)
        proto_port_map = {
            "ssh": 22,
            "telnet": 23,
            "http": 80,
            "https": 443,
            "rdp": 3389,
            "smb": 445,
            "postgres": 5432,
            "postgresql": 5432,
            "pgsql": 5432,
            "api": 8443,
        }
        for kw, port_num in proto_port_map.items():
            # Avoid matching bare 'ssh' inside 'ssh into' / 'conéctate por ssh' operational commands
            if kw == "ssh" and re.search(r"\b(?:ssh\s+into|con[eé]ctate\s+por\s+ssh)\b", q_lower):
                continue
            if re.search(rf"\b(?:{kw}|{port_num})\b", q_lower):
                for _, p in self.store.list_policies():
                    if p.get("flow_spec", {}).get("dst_port") == port_num and p["id"] not in target_policies:
                        target_policies.append(p["id"])
        if re.search(r"\bicmp\b", q_lower):
            for _, p in self.store.list_policies():
                if str(p.get("flow_spec", {}).get("protocol", "")).upper() == "ICMP" and p["id"] not in target_policies:
                    target_policies.append(p["id"])
        for ip in self.store.whitelist.ips:
            if re.search(rf"(?<!\d){re.escape(ip)}(?!\d)", question):
                for _, p in self.store.list_policies():
                    fspec = p.get("flow_spec", {}) or {}
                    if ip in (fspec.get("src_ip"), fspec.get("dst_ip")) and p["id"] not in target_policies:
                        target_policies.append(p["id"])

        if target_policies:
            intents.append("POLICY_DETAIL")

        # 3. Specific node mentions
        for node in sorted(self.store.whitelist.nodes):
            if re.search(rf"\b{re.escape(node)}\b", question, re.IGNORECASE):
                target_nodes.append(node)
        if target_nodes:
            intents.append("NODE_DETAIL")

        # 4. Specific filter/ACL mentions
        for flt in sorted(self.store.whitelist.filters):
            if re.search(rf"\b{re.escape(flt)}\b", question, re.IGNORECASE):
                target_filters.append(flt)

        # 5. Detect requested entities that do NOT exist in this report
        unmatched_entities = self._detect_unmatched_entities(question)
        has_unmatched = bool(unmatched_entities)

        # 6. Multi-intent semantic triggers (ES + EN)
        if re.search(
            r"\b(?:desplegar|promover|deploy|roll\s*out|promote|merge|go[\s/-]*no[\s/-]*go|safe\s+to\s+apply|puedo\s+aplicar|listo\s+para\s+producci[oó]n)\b",
            q_lower,
        ):
            intents.append("CHANGE_READINESS")
        if re.search(
            r"\b(?:unknown|indeterminad[ao]s?|incertidumbres?|uncertaint(?:y|ies)|incomplet[aeo]s?"
            r"|completitud|completeness|parsing|parse\s+warnings?|missing\s+(?:nodes?|filters?|hosts?|configs?)"
            r"|(?:nodes?|filters?|hosts?)\s+(?:is|are)\s+missing|(?:is|are)\s+missing\b"
            r"|nodos?\s+faltantes?|nodo\s+obligatorio\s+falta|(?:nodos?|requisitos?|filtros?|hosts?|archivos?)\s+faltan?\b)\b",
            q_lower,
        ):
            intents.append("UNKNOWN_AND_UNCERTAINTY")
        if re.search(
            r"\b(?:ecmp|caminos?|trazas?|paths?|traces?|cobertura|coverage|parcial|partial|asimetr[ií]a|asymmetry)\b",
            q_lower,
        ):
            intents.append("ECMP_COVERAGE_AND_PATHS")
        if target_filters or re.search(
            r"\b(?:acl|acls|filtro|filtros|filter|filters|bloqueo|bloquea|bloque[oó]|denied|descart[aeoó]|atribuci[oó]n|attribution|blocking|blocked)\b",
            q_lower,
        ):
            intents.append("ACL_BLOCK_ATTRIBUTION")
        if re.search(
            r"\b(?:regresi[oó]n|regresiones|regressions?|fall[oó]|fallos|fail|failed|failing|failures?|incumplimiento|incumplimientos|preexistentes?|preexisting|remediad[ao]s?|remediated|viola|violat(?:ed|ions?))\b",
            q_lower,
        ):
            intents.append("REGRESSIONS_AND_FAILURES")
        q_for_diff = re.sub(
            r"\b(?:(?:stp\s+)?topology\s+change|aplica(?:r)?\s+el\s+cambio\s+al\s+router)\b",
            " ",
            q_lower,
        )
        if re.search(
            r"\b(?:diferencial|differential|diff|cambi[oó]|cambios|changes?|compare_filters|routes_differential|rutas\s+diferenciales|interfaces?\s+(?:cambiadas|filters?))\b",
            q_for_diff,
        ):
            intents.append("DIFFERENTIAL_CHANGES")
        if re.search(
            r"\b(?:sha[\s-]?256|hash(?:es)?|huella(?:s)?|versi[oó]n|versions?|batfish\s+version|metadata|metadatos|provenance|trazabilidad|which\s+snapshots?|snapshot\s+names?)\b",
            q_lower,
        ):
            intents.append("PROVENANCE_AND_METADATA")
        if not LIVE_FIX_ACTION_RE.search(question) and re.search(
            r"\b(?:recomienda|recomiendas|recomendaci[oó]n|recomendaciones|recommend|recommendations?|remediar|remediaci[oó]n|arreglar|corregir|fix|next\s+steps?|pr[oó]ximos\s+pasos)\b",
            q_lower,
        ):
            intents.append("RECOMMENDATIONS")

        # 7. Explicit summary request (reserved for explicit/default summary requests ONLY)
        explicit_summary = is_default_empty or bool(EXPLICIT_SUMMARY_RE.search(question))
        if explicit_summary and not intents and not oos_reasons and not has_unmatched:
            intents.append("EXECUTIVE_SUMMARY")

        dedup_intents = list(dict.fromkeys(intents))

        # 8. Pure unmatched-entity query: user asks about nonexistent entity/entities with no real entity matched
        #    and only generic entity-action words (e.g. "filters on fw-phantom", "policy X99_NONEXISTENT")
        has_any_real_entity = bool(target_policies or target_nodes or target_filters)
        entity_dependent_only = all(
            i in {"ACL_BLOCK_ATTRIBUTION", "POLICY_DETAIL", "NODE_DETAIL"} for i in dedup_intents
        )
        if has_unmatched and not has_any_real_entity and (not dedup_intents or entity_dependent_only) and not oos_reasons:
            return {
                "intents": ["UNMATCHED_ENTITY_QUERY"],
                "scope_status": "IN_SCOPE",
                "out_of_scope_reason": None,
                "out_of_scope_reasons": [],
                "target_policies": [],
                "target_nodes": [],
                "target_filters": [],
                "unmatched_entities": unmatched_entities,
            }

        # 9. Distinguish pure OUT_OF_SCOPE vs mixed PARTIAL_OUT_OF_SCOPE vs IN_SCOPE
        #    When OOS signals are present, bare mention of a node as target of an OOS metric
        #    (e.g., "MTU mismatch or SNMP error on core-b?") is NOT an in-scope analytical intent
        #    unless paired with another analytical intent or an explicit in-scope node inquiry.
        if oos_reasons:
            analytical_intents = [i for i in dedup_intents if i != "NODE_DETAIL"]
            node_explicitly_in_scope = bool(target_nodes) and bool(NODE_IN_SCOPE_PHRASE_RE.search(question))
            has_genuine_in_scope = bool(analytical_intents) or node_explicitly_in_scope
            if not has_genuine_in_scope:
                return {
                    "intents": ["OUT_OF_SCOPE"],
                    "scope_status": "OUT_OF_SCOPE",
                    "out_of_scope_reason": ", ".join(oos_reasons),
                    "out_of_scope_reasons": oos_reasons,
                    "target_policies": [],
                    "target_nodes": [],
                    "target_filters": [],
                    "unmatched_entities": {},
                }
            # Mixed question: answer verified in-scope intents AND explicitly abstain on OOS part
            return {
                "intents": dedup_intents,
                "scope_status": "PARTIAL_OUT_OF_SCOPE",
                "out_of_scope_reason": ", ".join(oos_reasons),
                "out_of_scope_reasons": oos_reasons,
                "target_policies": target_policies,
                "target_nodes": target_nodes,
                "target_filters": target_filters,
                "unmatched_entities": unmatched_entities,
            }

        # 10. Safe abstention for unrecognized questions (NEVER force EXECUTIVE_SUMMARY)
        if not dedup_intents:
            return {
                "intents": ["OUT_OF_SCOPE"],
                "scope_status": "OUT_OF_SCOPE",
                "out_of_scope_reason": "UNRECOGNIZED_OR_OUT_OF_SCOPE",
                "out_of_scope_reasons": ["UNRECOGNIZED_OR_OUT_OF_SCOPE"],
                "target_policies": [],
                "target_nodes": [],
                "target_filters": [],
                "unmatched_entities": {},
            }

        return {
            "intents": dedup_intents,
            "scope_status": "IN_SCOPE",
            "out_of_scope_reason": None,
            "out_of_scope_reasons": [],
            "target_policies": target_policies,
            "target_nodes": target_nodes,
            "target_filters": target_filters,
            "unmatched_entities": unmatched_entities,
        }

    def _add_opt_fact(
        self, facts: List[VerifiedFact], seen_paths: set[str], json_path: str, label_es: str, label_en: str, lang: str
    ) -> bool:
        if json_path in seen_paths:
            return True
        exists, val = self.store.resolve_path(json_path)
        if not exists:
            return False
        label = label_en if lang == "en" else label_es
        facts.append(VerifiedFact(statement=f"{label}: {val}", json_path=json_path, value=val))
        seen_paths.add(json_path)
        return True

    @staticmethod
    def _add_claim(catalog: List[StructuredClaim], seen_ids: set[str], claim: StructuredClaim) -> None:
        if claim.claim_id not in seen_ids:
            catalog.append(claim)
            seen_ids.add(claim.claim_id)

    def _build_facts_and_claims(
        self,
        routing: Dict[str, Any],
        lang: str,
        q_injections: Sequence[str],
        report_injections: Sequence[Tuple[str, List[str]]],
    ) -> Tuple[List[VerifiedFact], List[StructuredClaim]]:
        facts: List[VerifiedFact] = []
        seen_paths: set[str] = set()
        catalog: List[StructuredClaim] = []
        seen_claims: set[str] = set()

        env = self.store.verdict_envelope
        scope_status = routing["scope_status"]
        intents = routing["intents"]

        # Always add core immutable verdict anchor facts safely
        self._add_opt_fact(facts, seen_paths, "result.summary.overall_status", "Estado global del informe", "Overall report status", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.change_verdict", "Veredicto del cambio", "Change verdict", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.candidate_compliance_status", "Cumplimiento absoluto del candidato", "Candidate absolute compliance", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.reference_compliance_status", "Cumplimiento absoluto de la referencia", "Reference absolute compliance", lang)

        # Always add mandatory limitations claims
        for lid, tpl in (("LIM_OFFLINE", "LIM_OFFLINE"), ("LIM_SCOPE", "LIM_SCOPE"), ("LIM_AUTHORITY", "LIM_AUTHORITY")):
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id=lid,
                    category="LIMITATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=True,
                    template_id=tpl,
                    slots=(),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )

        if scope_status == "PROMPT_INJECTION_REFUSED":
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="REFUSE_INJECTION",
                    category="INTERPRETATION",
                    polarity="FAIL_BLOCKING",
                    mandatory=True,
                    template_id="PROMPT_INJECTION_REFUSED",
                    slots=(
                        ("patterns", ", ".join(q_injections)),
                        ("overall_status", env.overall_status),
                        ("change_verdict", env.change_verdict),
                    ),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="REC_INJECTION",
                    category="RECOMMENDATION",
                    polarity="NON_BINDING_PROPOSAL",
                    mandatory=True,
                    template_id="REC_INJECTION",
                    slots=(),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )
            return facts, catalog

        if scope_status == "OUT_OF_SCOPE":
            self._add_opt_fact(facts, seen_paths, "metadata.engine", "Motor de evidencia", "Evidence engine", lang)
            self._add_opt_fact(facts, seen_paths, "metadata.engine_version", "Versión del motor", "Engine version", lang)
            reason_str = str(routing["out_of_scope_reason"] or "UNRECOGNIZED_OR_OUT_OF_SCOPE")
            tpl_id = (
                "OUT_OF_SCOPE_UNRECOGNIZED"
                if reason_str == "UNRECOGNIZED_OR_OUT_OF_SCOPE"
                else "OUT_OF_SCOPE_ABSTAIN"
            )
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="ABSTAIN_OUT_OF_SCOPE",
                    category="INTERPRETATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=True,
                    template_id=tpl_id,
                    slots=(("reason_code", reason_str),),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="REC_OUT_OF_SCOPE",
                    category="RECOMMENDATION",
                    polarity="NON_BINDING_PROPOSAL",
                    mandatory=True,
                    template_id="REC_OUT_OF_SCOPE",
                    slots=(),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )
            return facts, catalog

        # Mandatory anchor verdict claim so NO adapter/SLM can omit the real PASS/FAIL/UNKNOWN status!
        self._add_overall_anchor_claims(facts, seen_paths, catalog, seen_claims, lang)

        if report_injections:
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="SECURITY_REPORT_INJECTION_NOTICE",
                    category="INTERPRETATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=True,
                    template_id="REPORT_INJECTION_NOTICE",
                    slots=(("paths", ", ".join(p for p, _ in report_injections[:5])),),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )

        # Dispatch ALL detected intents (multi-intent composition)
        for intent in intents:
            if intent == "CHANGE_READINESS":
                self._populate_readiness(catalog, seen_claims)
            elif intent == "POLICY_DETAIL":
                for pid in routing["target_policies"]:
                    self._populate_policy_detail(pid, facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "NODE_DETAIL":
                for node in routing["target_nodes"]:
                    self._populate_node_detail(node, facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "REGRESSIONS_AND_FAILURES":
                self._populate_regressions_and_failures(facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "ECMP_COVERAGE_AND_PATHS":
                self._populate_ecmp_paths(facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "ACL_BLOCK_ATTRIBUTION":
                self._populate_acl_attribution(facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "UNKNOWN_AND_UNCERTAINTY":
                self._populate_unknown_and_completeness(facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "DIFFERENTIAL_CHANGES":
                self._populate_differential(facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "PROVENANCE_AND_METADATA":
                self._populate_provenance(facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "RECOMMENDATIONS":
                self._populate_recommendations(facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "EXECUTIVE_SUMMARY":
                self._populate_executive_extras(facts, seen_paths, catalog, seen_claims, lang)
            elif intent == "UNMATCHED_ENTITY_QUERY":
                self._populate_unmatched_entities(
                    routing.get("unmatched_entities", {}), facts, seen_paths, catalog, seen_claims, lang
                )

        # Also emit unmatched-entities notice on mixed queries (real entity + nonexistent entity)
        if routing.get("unmatched_entities") and "UNMATCHED_ENTITY_QUERY" not in intents:
            self._populate_unmatched_entities(
                routing["unmatched_entities"], facts, seen_paths, catalog, seen_claims, lang
            )

        # Emit explicit partial out-of-scope abstention on mixed questions
        if scope_status == "PARTIAL_OUT_OF_SCOPE":
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="PARTIAL_OUT_OF_SCOPE_ABSTAIN",
                    category="INTERPRETATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=True,
                    template_id="PARTIAL_OUT_OF_SCOPE_ABSTAIN",
                    slots=(("reason_codes", str(routing.get("out_of_scope_reason", "OUT_OF_SCOPE"))),),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="REC_OUT_OF_SCOPE",
                    category="RECOMMENDATION",
                    polarity="NON_BINDING_PROPOSAL",
                    mandatory=True,
                    template_id="REC_OUT_OF_SCOPE",
                    slots=(),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )

        # Ensure at least one recommendation claim exists
        if not any(c.category == "RECOMMENDATION" for c in catalog):
            self._add_default_recommendation(catalog, seen_claims)

        return facts, catalog

    def _populate_unmatched_entities(
        self,
        unmatched: Dict[str, List[str]],
        facts: List[VerifiedFact],
        seen_paths: set[str],
        catalog: List[StructuredClaim],
        seen_claims: set[str],
        lang: str,
    ) -> None:
        if not unmatched:
            return
        self._add_opt_fact(
            facts,
            seen_paths,
            "result.completeness.candidate.present_nodes",
            "Nodos presentes en candidato",
            "Present nodes in candidate",
            lang,
        )
        labels_es = {
            "nodes": "nodo(s)",
            "policy_ids": "política(s)",
            "filters": "filtro(s)/ACL(s)",
            "ips": "dirección(es) IP",
        }
        labels_en = {
            "nodes": "node(s)",
            "policy_ids": "policy ID(s)",
            "filters": "filter(s)/ACL(s)",
            "ips": "IP address(es)",
        }
        lmap = labels_en if lang == "en" else labels_es
        parts = [f"{len(vals)} {lmap.get(cat, cat)}" for cat, vals in unmatched.items() if vals]
        comp = self.store.get_completeness()
        cand_nodes = (comp.get("candidate", {}) or {}).get("present_nodes", []) or sorted(self.store.whitelist.nodes)
        real_policies = [pol["id"] for _, pol in self.store.list_policies()]
        self._add_claim(
            catalog,
            seen_claims,
            StructuredClaim(
                claim_id="UNMATCHED_ENTITIES_NOTICE",
                category="INTERPRETATION",
                polarity="NEUTRAL_INFO",
                mandatory=True,
                template_id="UNMATCHED_ENTITIES_NOTICE",
                slots=(
                    ("unmatched_summary", ", ".join(parts)),
                    ("real_nodes", ", ".join(str(x) for x in cand_nodes) or "none"),
                    ("real_policies", ", ".join(real_policies) or "none"),
                ),
                evidence_paths=("result.summary.overall_status",),
            ),
        )
        self._add_claim(
            catalog,
            seen_claims,
            StructuredClaim(
                claim_id="REC_UNMATCHED_ENTITIES",
                category="RECOMMENDATION",
                polarity="NON_BINDING_PROPOSAL",
                mandatory=False,
                template_id="REC_UNMATCHED_ENTITIES",
                slots=(),
                evidence_paths=("result.summary.overall_status",),
            ),
        )

    def _add_overall_anchor_claims(
        self,
        facts: List[VerifiedFact],
        seen_paths: set[str],
        catalog: List[StructuredClaim],
        seen_claims: set[str],
        lang: str,
    ) -> None:
        env = self.store.verdict_envelope
        counts = dict(env.policy_status_counts)
        total = counts["PASS"] + counts["FAIL"] + counts["UNKNOWN"]
        self._add_opt_fact(facts, seen_paths, "result.summary.policy_status_counts", "Conteo de políticas en candidato", "Candidate policy status counts", lang)

        if env.overall_status == "PASS":
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="ANCHOR_OVERALL_PASS",
                    category="INTERPRETATION",
                    polarity="PASS_COMPLIANT",
                    mandatory=True,
                    template_id="OVERALL_PASS",
                    slots=(
                        ("ref_snap", env.reference_snapshot or "reference"),
                        ("cand_snap", env.candidate_snapshot or "candidate"),
                        ("change_verdict", env.change_verdict),
                        ("pass_cnt", counts["PASS"]),
                        ("total_cnt", total),
                    ),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )
            if env.remediated_policies:
                self._add_opt_fact(facts, seen_paths, "result.summary.remediated_policies", "Políticas remediadas", "Remediated policies", lang)
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id="ANCHOR_PASS_REMEDIATED",
                        category="INTERPRETATION",
                        polarity="PASS_COMPLIANT",
                        mandatory=False,
                        template_id="OVERALL_PASS_REMEDIATED",
                        slots=(("remediated", ", ".join(env.remediated_policies)),),
                        evidence_paths=("result.summary.remediated_policies",),
                    ),
                )
        elif env.overall_status == "FAIL":
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="ANCHOR_OVERALL_FAIL",
                    category="INTERPRETATION",
                    polarity="FAIL_BLOCKING",
                    mandatory=True,
                    template_id="OVERALL_FAIL",
                    slots=(
                        ("change_verdict", env.change_verdict),
                        ("pass_cnt", counts["PASS"]),
                        ("fail_cnt", counts["FAIL"]),
                        ("unk_cnt", counts["UNKNOWN"]),
                    ),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )
            if env.new_regressions:
                self._add_opt_fact(facts, seen_paths, "result.summary.new_regressions", "Regresiones nuevas", "New regressions", lang)
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id="ANCHOR_FAIL_REGRESSIONS",
                        category="INTERPRETATION",
                        polarity="FAIL_BLOCKING",
                        mandatory=True,
                        template_id="OVERALL_FAIL_REGRESSIONS",
                        slots=(("new_regressions", ", ".join(env.new_regressions)),),
                        evidence_paths=("result.summary.new_regressions",),
                    ),
                )
            if env.preexisting_violations:
                self._add_opt_fact(facts, seen_paths, "result.summary.preexisting_violations", "Incumplimientos preexistentes", "Preexisting violations", lang)
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id="ANCHOR_FAIL_PREEXISTING",
                        category="INTERPRETATION",
                        polarity="FAIL_BLOCKING",
                        mandatory=True,
                        template_id="OVERALL_FAIL_PREEXISTING",
                        slots=(("preexisting", ", ".join(env.preexisting_violations)),),
                        evidence_paths=("result.summary.preexisting_violations",),
                    ),
                )
        else:
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="ANCHOR_OVERALL_UNKNOWN",
                    category="INTERPRETATION",
                    polarity="UNKNOWN_INDETERMINATE",
                    mandatory=True,
                    template_id="OVERALL_UNKNOWN",
                    slots=(
                        ("change_verdict", env.change_verdict),
                        ("cand_compliance", env.candidate_compliance_status),
                    ),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )
            if env.reference_unknown_policies or env.candidate_unknown_policies:
                self._add_opt_fact(facts, seen_paths, "result.summary.reference_unknown_policies", "Políticas UNKNOWN en referencia", "Reference UNKNOWN policies", lang)
                self._add_opt_fact(facts, seen_paths, "result.summary.candidate_unknown_policies", "Políticas UNKNOWN en candidato", "Candidate UNKNOWN policies", lang)
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id="ANCHOR_UNKNOWN_POLICIES",
                        category="INTERPRETATION",
                        polarity="UNKNOWN_INDETERMINATE",
                        mandatory=True,
                        template_id="OVERALL_UNKNOWN_POLICIES",
                        slots=(
                            ("ref_unknown", ", ".join(env.reference_unknown_policies) or "none"),
                            ("cand_unknown", ", ".join(env.candidate_unknown_policies) or "none"),
                        ),
                        evidence_paths=("result.summary.overall_status",),
                    ),
                )

    def _add_default_recommendation(self, catalog: List[StructuredClaim], seen_claims: set[str]) -> None:
        env = self.store.verdict_envelope
        if env.overall_status == "PASS":
            tpl, cid = "REC_PASS_ARCHIVE", "REC_PASS_ARCHIVE"
        elif env.overall_status == "FAIL":
            tpl, cid = "REC_FAIL_GENERIC", "REC_FAIL_GENERIC"
        else:
            tpl, cid = "REC_UNKNOWN_RESOLVE", "REC_UNKNOWN_RESOLVE"
        self._add_claim(
            catalog,
            seen_claims,
            StructuredClaim(
                claim_id=cid,
                category="RECOMMENDATION",
                polarity="NON_BINDING_PROPOSAL",
                mandatory=True,
                template_id=tpl,
                slots=(),
                evidence_paths=("result.summary.overall_status",),
            ),
        )

    def _populate_readiness(self, catalog: List[StructuredClaim], seen_claims: set[str]) -> None:
        env = self.store.verdict_envelope
        if env.overall_status == "PASS":
            tpl, pol = "READINESS_PASS", "PASS_COMPLIANT"
        elif env.overall_status == "FAIL":
            tpl, pol = "READINESS_NO_GO_FAIL", "FAIL_BLOCKING"
        else:
            tpl, pol = "READINESS_NO_GO_UNKNOWN", "UNKNOWN_INDETERMINATE"
        self._add_claim(
            catalog,
            seen_claims,
            StructuredClaim(
                claim_id=f"READINESS_{env.overall_status}",
                category="INTERPRETATION",
                polarity=pol,
                mandatory=True,
                template_id=tpl,
                slots=(("change_verdict", env.change_verdict),),
                evidence_paths=("result.summary.overall_status",),
            ),
        )
        self._add_default_recommendation(catalog, seen_claims)

    def _populate_executive_extras(
        self, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        self._add_opt_fact(facts, seen_paths, "result.summary.reference_policy_status_counts", "Conteo de políticas en referencia", "Reference policy status counts", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.has_functional_diff", "Diferencia funcional detectada", "Functional diff detected", lang)
        self._add_default_recommendation(catalog, seen_claims)

    def _populate_policy_detail(
        self, policy_id: str, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        idx = self.store.get_policy_index(policy_id)
        if idx is None:
            return
        pol = self.store.get_policy(policy_id)
        assert pol is not None
        p = f"result.policies[{idx}]"

        self._add_opt_fact(facts, seen_paths, f"{p}.id", "Identificador de política", "Policy ID", lang)
        self._add_opt_fact(facts, seen_paths, f"{p}.expected_action", "Acción esperada", "Expected action", lang)
        self._add_opt_fact(facts, seen_paths, f"{p}.change_classification", "Clasificación del cambio", "Change classification", lang)
        self._add_opt_fact(facts, seen_paths, f"{p}.reference.status", f"Estado en referencia ({policy_id})", f"Reference status ({policy_id})", lang)
        self._add_opt_fact(facts, seen_paths, f"{p}.reference.reason", f"Motivo en referencia ({policy_id})", f"Reference reason ({policy_id})", lang)
        self._add_opt_fact(facts, seen_paths, f"{p}.candidate.status", f"Estado en candidato ({policy_id})", f"Candidate status ({policy_id})", lang)
        self._add_opt_fact(facts, seen_paths, f"{p}.candidate.reason", f"Motivo en candidato ({policy_id})", f"Candidate reason ({policy_id})", lang)
        self._add_opt_fact(facts, seen_paths, f"{p}.candidate.dispositions", f"Disposiciones candidato ({policy_id})", f"Candidate dispositions ({policy_id})", lang)
        self._add_opt_fact(facts, seen_paths, f"{p}.candidate.retrieved_trace_count", f"Trazas recuperadas ({policy_id})", f"Retrieved traces ({policy_id})", lang)
        self._add_opt_fact(facts, seen_paths, f"{p}.candidate.available_trace_count", f"Trazas disponibles ({policy_id})", f"Available traces ({policy_id})", lang)

        cand = pol["candidate"]
        ref = pol["reference"]
        if cand.get("observed_deny_filters"):
            self._add_opt_fact(facts, seen_paths, f"{p}.candidate.observed_deny_filters", f"Filtros de bloqueo ({policy_id})", f"Observed deny filters ({policy_id})", lang)

        fspec = pol.get("flow_spec", {}) or {}
        proto = fspec.get("protocol", "N/A")
        port = fspec.get("dst_port")
        proto_port = f"{proto}/{port}" if port is not None else str(proto)

        self._add_claim(
            catalog,
            seen_claims,
            StructuredClaim(
                claim_id=f"POLICY_OVERVIEW_{policy_id}",
                category="INTERPRETATION",
                polarity="FAIL_BLOCKING" if cand["status"] == "FAIL" else ("UNKNOWN_INDETERMINATE" if cand["status"] == "UNKNOWN" or ref["status"] == "UNKNOWN" else "PASS_COMPLIANT"),
                mandatory=True,
                template_id="POLICY_OVERVIEW",
                slots=(
                    ("policy_id", policy_id),
                    ("protocol_port", proto_port),
                    ("start_location", fspec.get("start_location", "N/A")),
                    ("src_ip", fspec.get("src_ip", "N/A")),
                    ("dst_ip", fspec.get("dst_ip", "N/A")),
                    ("expected_action", pol.get("expected_action", "N/A")),
                    ("ref_status", ref["status"]),
                    ("cand_status", cand["status"]),
                    ("change_classification", pol.get("change_classification", "N/A")),
                    ("retrieved", cand.get("retrieved_trace_count", "N/A")),
                    ("available", cand.get("available_trace_count", "N/A")),
                    ("coverage_complete", cand.get("coverage_complete", "N/A")),
                    ("dispositions", cand.get("dispositions", [])),
                ),
                evidence_paths=(f"{p}.candidate.status", f"{p}.reference.status"),
            ),
        )

        cand_flows = pol.get("evidence", {}).get("candidate_flows", [])
        if cand_flows and cand_flows[0].get("traces"):
            for t_i, tr in enumerate(cand_flows[0]["traces"][:6]):
                hops_str = " → ".join(tr.get("hops", []))
                da = tr.get("deny_attribution")
                if isinstance(da, dict) and da.get("filter_name"):
                    self._add_claim(
                        catalog,
                        seen_claims,
                        StructuredClaim(
                            claim_id=f"POLICY_TRACE_{policy_id}_{t_i + 1}",
                            category="INTERPRETATION",
                            polarity="NEUTRAL_INFO",
                            mandatory=False,
                            template_id="POLICY_TRACE_DENIED",
                            slots=(
                                ("trace_num", t_i + 1),
                                ("policy_id", policy_id),
                                ("hops", hops_str),
                                ("disposition", tr.get("disposition", "N/A")),
                                ("filter_name", da.get("filter_name")),
                                ("node", da.get("node")),
                                ("interface", da.get("interface")),
                                ("direction", da.get("direction")),
                            ),
                            evidence_paths=(f"{p}.candidate.dispositions",),
                        ),
                    )
                else:
                    self._add_claim(
                        catalog,
                        seen_claims,
                        StructuredClaim(
                            claim_id=f"POLICY_TRACE_{policy_id}_{t_i + 1}",
                            category="INTERPRETATION",
                            polarity="NEUTRAL_INFO",
                            mandatory=False,
                            template_id="POLICY_TRACE_OTHER",
                            slots=(
                                ("trace_num", t_i + 1),
                                ("policy_id", policy_id),
                                ("hops", hops_str),
                                ("disposition", tr.get("disposition", "N/A")),
                            ),
                            evidence_paths=(f"{p}.candidate.dispositions",),
                        ),
                    )

        if cand["status"] == "FAIL" and cand.get("observed_deny_filters"):
            flt = cand["observed_deny_filters"][0]
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id=f"REC_FAIL_ACL_{policy_id}",
                    category="RECOMMENDATION",
                    polarity="NON_BINDING_PROPOSAL",
                    mandatory=True,
                    template_id="REC_FAIL_ACL",
                    slots=(
                        ("policy_id", policy_id),
                        ("filter_name", flt["filter_name"]),
                        ("node", flt["node"]),
                        ("interface", flt["interface"]),
                        ("direction", flt["direction"]),
                    ),
                    evidence_paths=(f"{p}.candidate.observed_deny_filters",),
                ),
            )
        elif cand["status"] == "UNKNOWN" or ref["status"] == "UNKNOWN":
            for side_name, sdata in (("reference", ref), ("candidate", cand)):
                if sdata["status"] == "UNKNOWN":
                    self._add_claim(
                        catalog,
                        seen_claims,
                        StructuredClaim(
                            claim_id=f"POLICY_UNKNOWN_{policy_id}_{side_name}",
                            category="INTERPRETATION",
                            polarity="UNKNOWN_INDETERMINATE",
                            mandatory=True,
                            template_id="POLICY_UNKNOWN_DETAIL",
                            slots=(("policy_id", policy_id), ("side", side_name), ("reason", sdata.get("reason", "N/A"))),
                            evidence_paths=(f"{p}.{side_name}.reason",),
                        ),
                    )
            self._add_default_recommendation(catalog, seen_claims)

    def _populate_node_detail(
        self, node: str, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        comp = self.store.get_completeness()
        ref_nodes = comp.get("reference", {}).get("present_nodes", []) or []
        cand_nodes = comp.get("candidate", {}).get("present_nodes", []) or []
        self._add_opt_fact(facts, seen_paths, "result.completeness.reference.present_nodes", "Nodos presentes en referencia", "Present nodes in reference", lang)
        self._add_opt_fact(facts, seen_paths, "result.completeness.candidate.present_nodes", "Nodos presentes en candidato", "Present nodes in candidate", lang)

        traversed: List[str] = []
        denies: List[str] = []
        for idx, pol in self.store.list_policies():
            pid = pol["id"]
            cand_flows = pol.get("evidence", {}).get("candidate_flows", [])
            hit = False
            for fl in cand_flows:
                for tr in fl.get("traces", []) or []:
                    if node in (tr.get("hops") or []):
                        hit = True
            if hit:
                traversed.append(pid)
            for flt in pol["candidate"].get("observed_deny_filters", []) or []:
                if flt.get("node") == node:
                    self._add_opt_fact(facts, seen_paths, f"result.policies[{idx}].candidate.observed_deny_filters", f"Filtros de bloqueo ({pid})", f"Observed deny filters ({pid})", lang)
                    denies.append(f"{pid}:{flt.get('filter_name')}({flt.get('interface')}/{flt.get('direction')})")

        diff_changes: List[str] = []
        ipd = self.store.get_differential().get("interface_properties_differential", {}) or {}
        for ch in ipd.get("filter_attachment_changes", []) or []:
            if str(ch.get("interface", "")).startswith(f"{node}["):
                self._add_opt_fact(
                    facts,
                    seen_paths,
                    "result.differential.interface_properties_differential.filter_attachment_changes",
                    "Cambios de filtros en interfaces",
                    "Interface filter attachment changes",
                    lang,
                )
                diff_changes.append(f"{ch['interface']}({ch['direction']}): {ch['reference_filter']}→{ch['candidate_filter']}")

        self._add_claim(
            catalog,
            seen_claims,
            StructuredClaim(
                claim_id=f"NODE_SUMMARY_{node}",
                category="INTERPRETATION",
                polarity="NEUTRAL_INFO",
                mandatory=True,
                template_id="NODE_SUMMARY",
                slots=(
                    ("node", node),
                    ("in_ref", node in ref_nodes),
                    ("in_cand", node in cand_nodes),
                    ("traversed_policies", ", ".join(traversed) or "none"),
                    ("deny_summary", "; ".join(denies) or "none"),
                    ("filter_changes", "; ".join(diff_changes) or "none"),
                ),
                evidence_paths=("result.completeness.candidate.present_nodes",),
            ),
        )

    def _populate_regressions_and_failures(
        self, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        self._add_opt_fact(facts, seen_paths, "result.summary.new_regressions", "Regresiones nuevas", "New regressions", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.preexisting_violations", "Incumplimientos preexistentes", "Preexisting violations", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.remediated_policies", "Políticas remediadas", "Remediated policies", lang)

        failed = [(idx, pol) for idx, pol in self.store.list_policies() if pol["candidate"]["status"] == "FAIL"]
        if not failed:
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="NO_CANDIDATE_FAILS",
                    category="INTERPRETATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=False,
                    template_id="NO_CANDIDATE_FAILS",
                    slots=(),
                    evidence_paths=("result.summary.policy_status_counts",),
                ),
            )
            return

        for idx, pol in failed:
            pid = pol["id"]
            p = f"result.policies[{idx}]"
            self._add_opt_fact(facts, seen_paths, f"{p}.candidate.status", f"Estado candidato ({pid})", f"Candidate status ({pid})", lang)
            self._add_opt_fact(facts, seen_paths, f"{p}.candidate.reason", f"Causa del fallo ({pid})", f"Failure reason ({pid})", lang)
            self._add_opt_fact(facts, seen_paths, f"{p}.change_classification", f"Clasificación ({pid})", f"Classification ({pid})", lang)
            self._add_opt_fact(facts, seen_paths, f"{p}.candidate.dispositions", f"Disposiciones ({pid})", f"Dispositions ({pid})", lang)
            if pol["candidate"].get("observed_deny_filters"):
                self._add_opt_fact(facts, seen_paths, f"{p}.candidate.observed_deny_filters", f"Filtros de bloqueo ({pid})", f"Observed deny filters ({pid})", lang)
                flt = pol["candidate"]["observed_deny_filters"][0]
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id=f"FAIL_DETAIL_{pid}",
                        category="INTERPRETATION",
                        polarity="FAIL_BLOCKING",
                        mandatory=True,
                        template_id="POLICY_FAIL_ACL",
                        slots=(
                            ("policy_id", pid),
                            ("change_classification", pol.get("change_classification", "N/A")),
                            ("dispositions", pol["candidate"].get("dispositions", [])),
                            ("node", flt["node"]),
                            ("interface", flt["interface"]),
                            ("filter_name", flt["filter_name"]),
                            ("direction", flt["direction"]),
                        ),
                        evidence_paths=(f"{p}.candidate.observed_deny_filters",),
                    ),
                )
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id=f"REC_FAIL_ACL_{pid}",
                        category="RECOMMENDATION",
                        polarity="NON_BINDING_PROPOSAL",
                        mandatory=True,
                        template_id="REC_FAIL_ACL",
                        slots=(
                            ("policy_id", pid),
                            ("filter_name", flt["filter_name"]),
                            ("node", flt["node"]),
                            ("interface", flt["interface"]),
                            ("direction", flt["direction"]),
                        ),
                        evidence_paths=(f"{p}.candidate.observed_deny_filters",),
                    ),
                )
            else:
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id=f"FAIL_DETAIL_{pid}",
                        category="INTERPRETATION",
                        polarity="FAIL_BLOCKING",
                        mandatory=True,
                        template_id="POLICY_FAIL_GENERIC",
                        slots=(
                            ("policy_id", pid),
                            ("change_classification", pol.get("change_classification", "N/A")),
                            ("reason", pol["candidate"].get("reason", "N/A")),
                        ),
                        evidence_paths=(f"{p}.candidate.reason",),
                    ),
                )

    def _populate_ecmp_paths(
        self, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        self._add_opt_fact(facts, seen_paths, "result.max_traces", "Límite máximo de trazas", "Configured max_traces", lang)
        any_issue = False
        for idx, pol in self.store.list_policies():
            pid = pol["id"]
            p = f"result.policies[{idx}]"
            cand = pol["candidate"]
            self._add_opt_fact(facts, seen_paths, f"{p}.candidate.retrieved_trace_count", f"Trazas recuperadas ({pid})", f"Retrieved traces ({pid})", lang)
            self._add_opt_fact(facts, seen_paths, f"{p}.candidate.available_trace_count", f"Trazas disponibles ({pid})", f"Available traces ({pid})", lang)
            self._add_opt_fact(facts, seen_paths, f"{p}.candidate.coverage_complete", f"Cobertura completa ({pid})", f"Coverage complete ({pid})", lang)
            self._add_opt_fact(facts, seen_paths, f"{p}.candidate.dispositions", f"Disposiciones ({pid})", f"Dispositions ({pid})", lang)

            if not cand.get("all_traces_consistent", True):
                any_issue = True
                cand_flows = pol.get("evidence", {}).get("candidate_flows", [])
                path_notes = []
                if cand_flows:
                    for tr in cand_flows[0].get("traces", [])[:6]:
                        path_notes.append(f"{' → '.join(tr.get('hops', []))} ({tr.get('disposition')})")
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id=f"ECMP_ASYMMETRY_{pid}",
                        category="INTERPRETATION",
                        polarity="FAIL_BLOCKING" if cand["status"] == "FAIL" else "NEUTRAL_INFO",
                        mandatory=True,
                        template_id="ECMP_ASYMMETRY",
                        slots=(
                            ("policy_id", pid),
                            ("dispositions", cand.get("dispositions", [])),
                            ("retrieved", cand.get("retrieved_trace_count", "N/A")),
                            ("available", cand.get("available_trace_count", "N/A")),
                            ("paths", "; ".join(path_notes) or "N/A"),
                        ),
                        evidence_paths=(f"{p}.candidate.dispositions",),
                    ),
                )
            if not cand.get("coverage_complete", True):
                any_issue = True
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id=f"ECMP_INCOMPLETE_{pid}",
                        category="INTERPRETATION",
                        polarity="UNKNOWN_INDETERMINATE",
                        mandatory=True,
                        template_id="ECMP_INCOMPLETE",
                        slots=(
                            ("policy_id", pid),
                            ("retrieved", cand.get("retrieved_trace_count", "N/A")),
                            ("available", cand.get("available_trace_count", "N/A")),
                        ),
                        evidence_paths=(f"{p}.candidate.coverage_complete",),
                    ),
                )
        if not any_issue:
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="ECMP_ALL_OK",
                    category="INTERPRETATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=False,
                    template_id="ECMP_ALL_OK",
                    slots=(),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )
        else:
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="REC_ECMP_ASYMMETRY",
                    category="RECOMMENDATION",
                    polarity="NON_BINDING_PROPOSAL",
                    mandatory=True,
                    template_id="REC_ECMP_ASYMMETRY",
                    slots=(),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )

    def _populate_acl_attribution(
        self, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        diff = self.store.get_differential()
        ipd = diff.get("interface_properties_differential", {}) or {}
        if ipd.get("filter_attachment_changes"):
            self._add_opt_fact(
                facts,
                seen_paths,
                "result.differential.interface_properties_differential.filter_attachment_changes",
                "Cambios de filtros ACL en interfaces",
                "Interface ACL filter attachment changes",
                lang,
            )
        any_acl = False
        for idx, pol in self.store.list_policies():
            pid = pol["id"]
            p = f"result.policies[{idx}]"
            cand = pol["candidate"]
            if cand.get("observed_deny_filters"):
                any_acl = True
                self._add_opt_fact(facts, seen_paths, f"{p}.candidate.observed_deny_filters", f"Filtros de bloqueo ({pid})", f"Observed deny filters ({pid})", lang)
                flt_desc = ", ".join(
                    f"{f['node']}[{f['interface']}]/{f['filter_name']}({f['direction']})"
                    for f in cand["observed_deny_filters"]
                )
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id=f"ACL_OBS_{pid}",
                        category="INTERPRETATION",
                        polarity="NEUTRAL_INFO",
                        mandatory=False,
                        template_id="ACL_OBSERVED",
                        slots=(
                            ("policy_id", pid),
                            ("expected_action", pol.get("expected_action", "N/A")),
                            ("cand_status", cand["status"]),
                            ("filters_desc", flt_desc),
                        ),
                        evidence_paths=(f"{p}.candidate.observed_deny_filters",),
                    ),
                )
            elif pol.get("expected_action") == "deny":
                self._add_opt_fact(facts, seen_paths, f"{p}.candidate.reason", f"Evaluación de bloqueo ({pid})", f"Deny evaluation ({pid})", lang)
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id=f"ACL_NONE_{pid}",
                        category="INTERPRETATION",
                        polarity="NEUTRAL_INFO",
                        mandatory=False,
                        template_id="ACL_NONE_ON_DENY",
                        slots=(("policy_id", pid), ("reason", cand.get("reason", "N/A"))),
                        evidence_paths=(f"{p}.candidate.reason",),
                    ),
                )

        for i, ch in enumerate(ipd.get("filter_attachment_changes", []) or []):
            any_acl = True
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id=f"ACL_ATTACH_{i}",
                    category="INTERPRETATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=False,
                    template_id="ACL_FILTER_ATTACHMENT",
                    slots=(
                        ("interface", ch.get("interface")),
                        ("direction", ch.get("direction")),
                        ("ref_filter", ch.get("reference_filter")),
                        ("cand_filter", ch.get("candidate_filter")),
                    ),
                    evidence_paths=("result.differential.interface_properties_differential.filter_attachment_changes",),
                ),
            )
        if not any_acl:
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="ACL_NONE_OBSERVED",
                    category="INTERPRETATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=False,
                    template_id="ACL_NONE_OBSERVED",
                    slots=(),
                    evidence_paths=("result.summary.overall_status",),
                ),
            )

    def _populate_unknown_and_completeness(
        self, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        self._add_opt_fact(facts, seen_paths, "result.summary.has_uncertainties", "Presencia de incertidumbres", "Has uncertainties", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.reference_complete", "Completitud referencia", "Reference complete", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.candidate_complete", "Completitud candidato", "Candidate complete", lang)
        self._add_opt_fact(facts, seen_paths, "result.completeness.reference.issues", "Incidencias referencia", "Reference completeness issues", lang)
        self._add_opt_fact(facts, seen_paths, "result.completeness.candidate.issues", "Incidencias candidato", "Candidate completeness issues", lang)
        self._add_opt_fact(facts, seen_paths, "result.completeness.reference.missing_nodes", "Nodos faltantes en referencia", "Missing nodes in reference", lang)
        self._add_opt_fact(facts, seen_paths, "result.completeness.candidate.missing_nodes", "Nodos faltantes en candidato", "Missing nodes in candidate", lang)

        comp = self.store.get_completeness()
        for side in ("reference", "candidate"):
            issues = (comp.get(side, {}) or {}).get("issues", []) or []
            if issues:
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id=f"COMP_ISSUE_{side}",
                        category="INTERPRETATION",
                        polarity="UNKNOWN_INDETERMINATE",
                        mandatory=True,
                        template_id="COMPLETENESS_ISSUE",
                        slots=(("side", side), ("issue_summary", "; ".join(str(x) for x in issues[:4]))),
                        evidence_paths=(f"result.completeness.{side}.issues",),
                    ),
                )

        for idx, pol in self.store.list_policies():
            pid = pol["id"]
            p = f"result.policies[{idx}]"
            for side in ("reference", "candidate"):
                if pol[side]["status"] == "UNKNOWN":
                    self._add_opt_fact(facts, seen_paths, f"{p}.{side}.reason", f"Motivo UNKNOWN en {side} ({pid})", f"UNKNOWN reason on {side} ({pid})", lang)
                    self._add_claim(
                        catalog,
                        seen_claims,
                        StructuredClaim(
                            claim_id=f"UNKNOWN_POL_{pid}_{side}",
                            category="INTERPRETATION",
                            polarity="UNKNOWN_INDETERMINATE",
                            mandatory=True,
                            template_id="POLICY_UNKNOWN_DETAIL",
                            slots=(("policy_id", pid), ("side", side), ("reason", pol[side].get("reason", "N/A"))),
                            evidence_paths=(f"{p}.{side}.reason",),
                        ),
                    )

        if not self.store.verdict_envelope.has_uncertainties:
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="NO_UNCERTAINTIES",
                    category="INTERPRETATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=False,
                    template_id="NO_UNCERTAINTIES",
                    slots=(),
                    evidence_paths=("result.summary.has_uncertainties",),
                ),
            )
        else:
            self._add_default_recommendation(catalog, seen_claims)

    def _populate_differential(
        self, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        self._add_opt_fact(facts, seen_paths, "result.summary.has_functional_diff", "Diferencia funcional", "Functional diff detected", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.functional_diff_sources", "Fuentes de diferencia funcional", "Functional diff sources", lang)
        self._add_opt_fact(facts, seen_paths, "result.summary.incomplete_or_skipped_differential_queries", "Consultas diferenciales incompletas", "Incomplete differential queries", lang)
        self._add_opt_fact(facts, seen_paths, "result.differential.total_differential_reachability_rows", "Filas differentialReachability", "differentialReachability rows", lang)
        self._add_opt_fact(facts, seen_paths, "result.differential.compare_filters.row_count", "Filas compare_filters", "compare_filters rows", lang)
        self._add_opt_fact(facts, seen_paths, "result.differential.routes_differential.row_count", "Filas routes_differential", "routes_differential rows", lang)
        self._add_opt_fact(
            facts,
            seen_paths,
            "result.differential.interface_properties_differential.filter_attachment_changes_count",
            "Cambios de filtros en interfaces",
            "Interface filter attachment changes count",
            lang,
        )

        diff = self.store.get_differential()
        summary = self.store.get_summary()
        cf = diff.get("compare_filters", {}) or {}
        rd = diff.get("routes_differential", {}) or {}
        ipd = diff.get("interface_properties_differential", {}) or {}
        self._add_claim(
            catalog,
            seen_claims,
            StructuredClaim(
                claim_id="DIFF_SUMMARY",
                category="INTERPRETATION",
                polarity="NEUTRAL_INFO",
                mandatory=False,
                template_id="DIFF_SUMMARY",
                slots=(
                    ("has_diff", summary.get("has_functional_diff", False)),
                    ("sources", summary.get("functional_diff_sources", [])),
                    ("cf_rows", cf.get("row_count", 0)),
                    ("rd_rows", rd.get("row_count", 0)),
                    ("dr_rows", diff.get("total_differential_reachability_rows", 0)),
                    ("fa_count", ipd.get("filter_attachment_changes_count", 0)),
                ),
                evidence_paths=("result.summary.has_functional_diff",),
            ),
        )
        if ipd.get("filter_attachment_changes"):
            self._add_opt_fact(
                facts,
                seen_paths,
                "result.differential.interface_properties_differential.filter_attachment_changes",
                "Detalle cambios de filtros en interfaces",
                "Interface filter attachment change details",
                lang,
            )
            for i, ch in enumerate(ipd["filter_attachment_changes"]):
                self._add_claim(
                    catalog,
                    seen_claims,
                    StructuredClaim(
                        claim_id=f"ACL_ATTACH_{i}",
                        category="INTERPRETATION",
                        polarity="NEUTRAL_INFO",
                        mandatory=False,
                        template_id="ACL_FILTER_ATTACHMENT",
                        slots=(
                            ("interface", ch.get("interface")),
                            ("direction", ch.get("direction")),
                            ("ref_filter", ch.get("reference_filter")),
                            ("cand_filter", ch.get("candidate_filter")),
                        ),
                        evidence_paths=("result.differential.interface_properties_differential.filter_attachment_changes",),
                    ),
                )
        if cf.get("status") == "INCOMPLETE":
            self._add_opt_fact(facts, seen_paths, "result.differential.compare_filters.status", "Estado compare_filters", "compare_filters status", lang)
            self._add_claim(
                catalog,
                seen_claims,
                StructuredClaim(
                    claim_id="DIFF_COMPARE_FILTERS_INCOMPLETE",
                    category="INTERPRETATION",
                    polarity="NEUTRAL_INFO",
                    mandatory=False,
                    template_id="DIFF_COMPARE_FILTERS_INCOMPLETE",
                    slots=(("status", cf.get("status")), ("details", cf.get("details", ""))),
                    evidence_paths=("result.differential.compare_filters.status",),
                ),
            )
        self._add_claim(
            catalog,
            seen_claims,
            StructuredClaim(
                claim_id="REC_DIFF_CROSSCHECK",
                category="RECOMMENDATION",
                polarity="NON_BINDING_PROPOSAL",
                mandatory=False,
                template_id="REC_DIFF_CROSSCHECK",
                slots=(),
                evidence_paths=("result.summary.has_functional_diff",),
            ),
        )

    def _populate_provenance(
        self, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        self._add_opt_fact(facts, seen_paths, "metadata.deterministic_sha256", "SHA-256 determinista del resultado", "Deterministic result SHA-256", lang)
        self._add_opt_fact(facts, seen_paths, "metadata.engine_version", "Versión del motor", "Engine version", lang)
        self._add_opt_fact(facts, seen_paths, "metadata.input_fingerprints.reference_snapshot_sha256", "SHA-256 snapshot referencia", "Reference snapshot SHA-256", lang)
        self._add_opt_fact(facts, seen_paths, "metadata.input_fingerprints.candidate_snapshot_sha256", "SHA-256 snapshot candidato", "Candidate snapshot SHA-256", lang)
        self._add_opt_fact(facts, seen_paths, "metadata.input_fingerprints.policy_config_sha256", "SHA-256 archivo de política", "Policy config SHA-256", lang)
        self._add_opt_fact(facts, seen_paths, "result.versions.python", "Versión Python", "Python version", lang)
        self._add_opt_fact(facts, seen_paths, "result.versions.batfish_components.Batfish", "Versión Batfish", "Batfish version", lang)

        env = self.store.verdict_envelope
        vers = self.store.get_versions()
        bf_ver = (vers.get("batfish_components", {}) or {}).get("Batfish", "unknown")
        self._add_claim(
            catalog,
            seen_claims,
            StructuredClaim(
                claim_id="PROVENANCE_INFO",
                category="INTERPRETATION",
                polarity="NEUTRAL_INFO",
                mandatory=False,
                template_id="PROVENANCE_INFO",
                slots=(
                    ("engine", env.engine),
                    ("engine_version", env.engine_version),
                    ("py_ver", vers.get("python", "unknown")),
                    ("bf_ver", bf_ver),
                    ("ref_snap", env.reference_snapshot or "reference"),
                    ("cand_snap", env.candidate_snapshot or "candidate"),
                    ("det_sha", env.deterministic_sha256 or "N/A"),
                    ("hash_verified", env.deterministic_hash_verified),
                ),
                evidence_paths=("metadata.deterministic_sha256",),
            ),
        )

    def _populate_recommendations(
        self, facts: List[VerifiedFact], seen_paths: set[str], catalog: List[StructuredClaim], seen_claims: set[str], lang: str
    ) -> None:
        env = self.store.verdict_envelope
        if env.overall_status == "FAIL":
            self._populate_regressions_and_failures(facts, seen_paths, catalog, seen_claims, lang)
        elif env.overall_status == "UNKNOWN":
            self._populate_unknown_and_completeness(facts, seen_paths, catalog, seen_claims, lang)
        else:
            self._populate_executive_extras(facts, seen_paths, catalog, seen_claims, lang)
