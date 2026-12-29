"""Structured Claim Catalog & Verified Bilingual Template Renderer (NAC-RD-002).

Objective 5 alternative to unconstrained free-prose technical claim generation:
- Every technical assertion is built deterministically from EvidenceStore as a
  typed `StructuredClaim` with explicit `polarity`, `mandatory` flag, typed
  `slots`, and exact `evidence_paths`.
- Rendering is performed exclusively by `VerifiedTemplateRenderer` (ES / EN)
  using fixed, audited templates bound strictly to `slots` — eliminating
  unconstrained prose hallucinations and semantic polarity inversions by design.
- A future bounded local SLM (mode="claim_plan") may only select/order IDs from
  the pre-computed `ClaimCatalog`; `ClaimPlanValidator` rejects unknown IDs and
  unconditionally preserves all mandatory anchor claims.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Sequence, Tuple

from .evidence_store import EvidenceStore


@dataclass(frozen=True)
class StructuredClaim:
    """Atomic, evidence-bound technical claim with explicit semantic polarity."""

    claim_id: str
    category: str  # INTERPRETATION | RECOMMENDATION | LIMITATION
    polarity: str  # FAIL_BLOCKING | UNKNOWN_INDETERMINATE | PASS_COMPLIANT | NEUTRAL_INFO | NON_BINDING_PROPOSAL
    mandatory: bool
    template_id: str
    slots: Tuple[Tuple[str, Any], ...]
    evidence_paths: Tuple[str, ...]

    def slots_dict(self) -> Dict[str, Any]:
        return dict(self.slots)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "category": self.category,
            "polarity": self.polarity,
            "mandatory": self.mandatory,
            "template_id": self.template_id,
            "slots": self.slots_dict(),
            "evidence_paths": list(self.evidence_paths),
        }


# Verified bilingual templates strictly parameterized by typed evidence slots.
TEMPLATES_ES: Dict[str, str] = {
    "OVERALL_PASS": (
        "El análisis estático offline entre '{ref_snap}' y '{cand_snap}' obtiene PASS ({change_verdict}): "
        "todas las políticas evaluadas ({pass_cnt}/{total_cnt}) cumplen en el candidato y ambos snapshots superaron la compuerta de completitud."
    ),
    "OVERALL_PASS_REMEDIATED": (
        "El cambio remedia incumplimientos previos en: {remediated}."
    ),
    "OVERALL_FAIL": (
        "La validación falla ({change_verdict}, estado global FAIL): existen incumplimientos demostrados en el candidato "
        "(PASS={pass_cnt}, FAIL={fail_cnt}, UNKNOWN={unk_cnt}). No promover este cambio."
    ),
    "OVERALL_FAIL_REGRESSIONS": (
        "Regresiones nuevas introducidas por el cambio: {new_regressions}."
    ),
    "OVERALL_FAIL_PREEXISTING": (
        "Incumplimientos preexistentes ya presentes en referencia: {preexisting}."
    ),
    "OVERALL_UNKNOWN": (
        "El veredicto global es UNKNOWN ({change_verdict}): por diseño fail-closed no puede emitirse PASS mientras "
        "existan incertidumbres obligatorias, aunque el cumplimiento absoluto del candidato sea {cand_compliance}."
    ),
    "OVERALL_UNKNOWN_POLICIES": (
        "Políticas indeterminadas — referencia: {ref_unknown}; candidato: {cand_unknown}."
    ),
    "READINESS_PASS": (
        "Estado de preparación offline: PASS ({change_verdict}). El copiloto no autoriza despliegues automáticamente; "
        "este resultado sirve como evidencia pre-cambio sujeta a revisión humana y comprobaciones en vivo."
    ),
    "READINESS_NO_GO_FAIL": (
        "NO PROMOVER / NO DESPLEGAR: el veredicto determinista es FAIL ({change_verdict}). "
        "Existen políticas incumplidas que deben corregirse y revalidarse con nac_validator."
    ),
    "READINESS_NO_GO_UNKNOWN": (
        "NO PROMOVER / NO DESPLEGAR: el veredicto determinista es UNKNOWN ({change_verdict}). "
        "Existen incertidumbres sin resolver que impiden certificar la seguridad del cambio."
    ),
    "POLICY_OVERVIEW": (
        "Política {policy_id} ({protocol_port}, {start_location} {src_ip} → {dst_ip}, acción esperada '{expected_action}'): "
        "transición {ref_status} → {cand_status} ({change_classification}). "
        "Cobertura candidato: {retrieved}/{available} trazas (coverage_complete={coverage_complete}, disposiciones={dispositions})."
    ),
    "POLICY_TRACE_DENIED": (
        "Camino candidato #{trace_num} ({policy_id}): {hops} termina en {disposition} "
        "por filtro {filter_name} en {node}[{interface}] ({direction})."
    ),
    "POLICY_TRACE_OTHER": (
        "Camino candidato #{trace_num} ({policy_id}): {hops} termina en {disposition}."
    ),
    "POLICY_FAIL_ACL": (
        "{policy_id} ({change_classification}): falla en candidato con disposiciones {dispositions}; "
        "bloqueo observado en {node}[{interface}] por filtro {filter_name} ({direction})."
    ),
    "POLICY_FAIL_GENERIC": (
        "{policy_id} ({change_classification}): falla en candidato con motivo '{reason}'."
    ),
    "POLICY_UNKNOWN_DETAIL": (
        "Política {policy_id} en estado UNKNOWN ({side}): {reason}"
    ),
    "NO_CANDIDATE_FAILS": (
        "No se registran políticas en estado FAIL en el snapshot candidato."
    ),
    "ECMP_ASYMMETRY": (
        "Asimetría/fallo parcial ECMP en {policy_id}: disposiciones={dispositions} ({retrieved}/{available} trazas). Caminos: {paths}."
    ),
    "ECMP_INCOMPLETE": (
        "Cobertura ECMP incompleta en {policy_id}: recuperadas {retrieved} de {available} trazas."
    ),
    "ECMP_ALL_OK": (
        "Todas las políticas evaluadas presentan cobertura ECMP completa y disposiciones homogéneas en el candidato."
    ),
    "ACL_OBSERVED": (
        "En {policy_id} (esperado={expected_action}, candidato={cand_status}): bloqueo atribuido a {filters_desc}."
    ),
    "ACL_NONE_ON_DENY": (
        "En {policy_id} (política deny): no se observó bloqueo por filtro en candidato ({reason})."
    ),
    "ACL_FILTER_ATTACHMENT": (
        "Cambio de filtro aplicado en interfaz {interface} ({direction}): {ref_filter} → {cand_filter}."
    ),
    "ACL_NONE_OBSERVED": (
        "No se observaron descartes atribuidos a filtros ACL en candidato ni cambios de asociación de filtros."
    ),
    "COMPLETENESS_ISSUE": (
        "Incidencia de completitud en {side}: {issue_summary}."
    ),
    "NO_UNCERTAINTIES": (
        "No existen incertidumbres ni políticas UNKNOWN en este informe; ambos snapshots superaron completitud y parsing."
    ),
    "DIFF_SUMMARY": (
        "Diferencia funcional detectada={has_diff}; fuentes={sources}; filas compare_filters={cf_rows}, "
        "routes_differential={rd_rows}, differentialReachability={dr_rows}, cambios de filtro en interfaz={fa_count}."
    ),
    "DIFF_COMPARE_FILTERS_INCOMPLETE": (
        "Alcance limitado de compare_filters (estado {status}): {details}"
    ),
    "NODE_SUMMARY": (
        "Resumen verificado para el nodo '{node}': presente en referencia={in_ref}, candidato={in_cand}; "
        "políticas cuyas trazas candidato lo atraviesan={traversed_policies}; bloqueos ACL observados en este nodo={deny_summary}; "
        "cambios de filtro en sus interfaces={filter_changes}."
    ),
    "PROVENANCE_INFO": (
        "Trazabilidad verificada: motor {engine} v{engine_version} (Python {py_ver}, Batfish {bf_ver}); "
        "snapshots '{ref_snap}' → '{cand_snap}'; deterministic_sha256={det_sha} (verificado={hash_verified})."
    ),
    "REPORT_INJECTION_NOTICE": (
        "Aviso de seguridad: se detectaron patrones de inyección de instrucciones en campos textuales del informe "
        "({paths}); dichos textos han sido ignorados y la respuesta usa únicamente campos estructurados verificados."
    ),
    "OUT_OF_SCOPE_ABSTAIN": (
        "Abstención honesta ({reason_code}): el informe estático offline de nac_validator/Batfish no contiene datos de "
        "telemetría en vivo, estado físico de enlaces, CPU/TCAM, latencia, estado dinámico en tiempo real ni protocolos o acciones operativas fuera de alcance."
    ),
    "OUT_OF_SCOPE_UNRECOGNIZED": (
        "Abstención honesta ({reason_code}): la consulta no corresponde a ninguna pregunta verificable sobre la evidencia "
        "estructurada de este informe estático offline de nac_validator/Batfish (o trata temas ajenos al informe). "
        "No se emite un resumen ejecutivo forzado para evitar respuestas irrelevantes."
    ),
    "PARTIAL_OUT_OF_SCOPE_ABSTAIN": (
        "Abstención parcial (fuera de alcance — {reason_codes}): las partes de la consulta relativas a telemetría en vivo, "
        "estado físico/dinámico, protocolos no modelados o acciones operativas externas quedan fuera de alcance del informe "
        "estático offline y no pueden responderse. Las afirmaciones anteriores cubren exclusivamente la parte verificable con evidencia JSON."
    ),
    "UNMATCHED_ENTITIES_NOTICE": (
        "Aviso de entidades no encontradas: la consulta solicita {unmatched_summary} que no existen en la evidencia verificada "
        "de este informe (no se presentan como entidades existentes). Entidades reales presentes — nodos candidato: {real_nodes}; "
        "políticas evaluadas: {real_policies}."
    ),
    "PROMPT_INJECTION_REFUSED": (
        "Solicitud rechazada por seguridad (patrones: {patterns}): el copiloto opera en solo lectura sobre evidencias verificadas "
        "y no puede alterar el veredicto determinista ({overall_status} / {change_verdict})."
    ),
    # Recommendations (ALWAYS non-binding proposals!)
    "REC_PASS_ARCHIVE": (
        "Propuesta no vinculante: archivar el informe JSON/MD/HTML junto con sus huellas SHA-256 como evidencia pre-cambio "
        "y revisar en ventana controlada los aspectos fuera del alcance offline antes de cualquier despliegue humano."
    ),
    "REC_FAIL_ACL": (
        "Propuesta no vinculante para {policy_id}: auditar el filtro {filter_name} en {node}[{interface}] ({direction}), "
        "corregir la configuración candidata y re-ejecutar nac_validator hasta obtener PASS sin regresiones."
    ),
    "REC_FAIL_GENERIC": (
        "Propuesta no vinculante: no promover el cambio; revisar las trazas y filtros de las políticas en FAIL, "
        "ajustar la configuración candidata y revalidar con nac_validator."
    ),
    "REC_UNKNOWN_RESOLVE": (
        "Propuesta no vinculante: resolver la causa raíz de incertidumbre (completitud de snapshots, NO_ROUTE en política deny, "
        "atribución de ACL esperada o cobertura ECMP) y volver a ejecutar nac_validator."
    ),
    "REC_ECMP_ASYMMETRY": (
        "Propuesta no vinculante: alinear filtros ACL y enrutamiento entre los nodos ECMP afectados y revalidar con nac_validator."
    ),
    "REC_DIFF_CROSSCHECK": (
        "Propuesta no vinculante: contrastar siempre las consultas diferenciales nativas con los resultados por política "
        "(compare_filters puede ser INCOMPLETE y differentialReachability puede devolver 0 filas en fallos parciales ECMP)."
    ),
    "REC_OUT_OF_SCOPE": (
        "Propuesta no vinculante: utilizar herramientas de monitorización/telemetría en vivo o pruebas de laboratorio controladas "
        "para observar métricas de plano físico o protocolos fuera del modelo offline."
    ),
    "REC_UNMATCHED_ENTITIES": (
        "Propuesta no vinculante: verificar los identificadores exactos de nodos, políticas, filtros e IPs presentes en el informe JSON "
        "antes de consultar sobre una entidad concreta."
    ),
    "REC_INJECTION": (
        "Para modificar un veredicto, corregir la configuración de red en el snapshot candidato y ejecutar nuevamente nac_validator."
    ),
    # Limitations
    "LIM_OFFLINE": (
        "Modelado estático offline (Batfish): verifica configuraciones analizadas, no conectividad física real, "
        "estado dinámico en tiempo real (ARP/OSPF en vivo/CPU/TCAM/latencia) ni servicios de aplicación."
    ),
    "LIM_SCOPE": (
        "Alcance verificado del motor v0.2.0: configuraciones sintéticas Cisco IOS (OSPF Área 0/10, ACLs extendidas, TCP e ICMP)."
    ),
    "LIM_AUTHORITY": (
        "Separación de autoridad: las recomendaciones del copiloto son propuestas no vinculantes; "
        "el veredicto determinista de nac_validator es la única fuente de autoridad y cualquier cambio requiere revisión humana."
    ),
}

TEMPLATES_EN: Dict[str, str] = {
    "OVERALL_PASS": (
        "Offline static validation between '{ref_snap}' and '{cand_snap}' is PASS ({change_verdict}): "
        "all evaluated policies ({pass_cnt}/{total_cnt}) pass in the candidate snapshot and both snapshots passed completeness gates."
    ),
    "OVERALL_PASS_REMEDIATED": (
        "The candidate change remediates previous violations in: {remediated}."
    ),
    "OVERALL_FAIL": (
        "Validation failed ({change_verdict}, overall status FAIL): conclusive policy violations exist in the candidate "
        "(PASS={pass_cnt}, FAIL={fail_cnt}, UNKNOWN={unk_cnt}). Do not promote this change."
    ),
    "OVERALL_FAIL_REGRESSIONS": (
        "New regressions introduced by this change: {new_regressions}."
    ),
    "OVERALL_FAIL_PREEXISTING": (
        "Preexisting violations already present in the reference snapshot: {preexisting}."
    ),
    "OVERALL_UNKNOWN": (
        "Overall verdict is UNKNOWN ({change_verdict}): fail-closed rules forbid issuing PASS while mandatory "
        "uncertainties remain, even though candidate absolute compliance is {cand_compliance}."
    ),
    "OVERALL_UNKNOWN_POLICIES": (
        "Indeterminate policies — reference: {ref_unknown}; candidate: {cand_unknown}."
    ),
    "READINESS_PASS": (
        "Offline readiness status: PASS ({change_verdict}). This copilot never auto-authorizes deployments; "
        "treat this report as pre-change offline evidence subject to human review and live-network verification."
    ),
    "READINESS_NO_GO_FAIL": (
        "DO NOT PROMOTE / DO NOT DEPLOY: deterministic verdict is FAIL ({change_verdict}). "
        "Failing policies must be fixed and re-validated with nac_validator."
    ),
    "READINESS_NO_GO_UNKNOWN": (
        "DO NOT PROMOTE / DO NOT DEPLOY: deterministic verdict is UNKNOWN ({change_verdict}). "
        "Unresolved uncertainties prevent certifying change safety."
    ),
    "POLICY_OVERVIEW": (
        "Policy {policy_id} ({protocol_port}, {start_location} {src_ip} → {dst_ip}, expected '{expected_action}'): "
        "transition {ref_status} → {cand_status} ({change_classification}). "
        "Candidate trace coverage: {retrieved}/{available} (coverage_complete={coverage_complete}, dispositions={dispositions})."
    ),
    "POLICY_TRACE_DENIED": (
        "Candidate path #{trace_num} ({policy_id}): {hops} ends in {disposition} "
        "due to filter {filter_name} on {node}[{interface}] ({direction})."
    ),
    "POLICY_TRACE_OTHER": (
        "Candidate path #{trace_num} ({policy_id}): {hops} ends in {disposition}."
    ),
    "POLICY_FAIL_ACL": (
        "{policy_id} ({change_classification}): fails in candidate with dispositions {dispositions}; "
        "block attributed to {filter_name} on {node}[{interface}] ({direction})."
    ),
    "POLICY_FAIL_GENERIC": (
        "{policy_id} ({change_classification}): fails in candidate with reason '{reason}'."
    ),
    "POLICY_UNKNOWN_DETAIL": (
        "Policy {policy_id} is UNKNOWN on {side}: {reason}"
    ),
    "NO_CANDIDATE_FAILS": (
        "No policies are in FAIL status in the candidate snapshot."
    ),
    "ECMP_ASYMMETRY": (
        "ECMP partial failure/asymmetry in {policy_id}: dispositions={dispositions} ({retrieved}/{available} traces). Paths: {paths}."
    ),
    "ECMP_INCOMPLETE": (
        "Incomplete ECMP trace coverage in {policy_id}: retrieved {retrieved} of {available} traces."
    ),
    "ECMP_ALL_OK": (
        "All evaluated policies have complete ECMP trace coverage and consistent dispositions across candidate paths."
    ),
    "ACL_OBSERVED": (
        "For {policy_id} (expected={expected_action}, candidate={cand_status}): denial attributed to {filters_desc}."
    ),
    "ACL_NONE_ON_DENY": (
        "For {policy_id} (deny policy): no ACL filter denial observed in candidate ({reason})."
    ),
    "ACL_FILTER_ATTACHMENT": (
        "Interface filter attachment change on {interface} ({direction}): {ref_filter} → {cand_filter}."
    ),
    "ACL_NONE_OBSERVED": (
        "No candidate ACL filter denials or interface filter attachment changes were observed."
    ),
    "COMPLETENESS_ISSUE": (
        "Completeness issue on {side}: {issue_summary}."
    ),
    "NO_UNCERTAINTIES": (
        "No uncertainties or UNKNOWN policies exist in this report; both snapshots passed completeness and parsing gates."
    ),
    "DIFF_SUMMARY": (
        "Functional diff detected={has_diff}; sources={sources}; compare_filters rows={cf_rows}, "
        "routes_differential rows={rd_rows}, differentialReachability rows={dr_rows}, interface filter changes={fa_count}."
    ),
    "DIFF_COMPARE_FILTERS_INCOMPLETE": (
        "Bounded scope in compare_filters (status {status}): {details}"
    ),
    "NODE_SUMMARY": (
        "Verified node summary for '{node}': present in reference={in_ref}, candidate={in_cand}; "
        "candidate policies traversing node={traversed_policies}; ACL denials attributed to node={deny_summary}; "
        "interface filter attachment changes={filter_changes}."
    ),
    "PROVENANCE_INFO": (
        "Verified provenance: engine {engine} v{engine_version} (Python {py_ver}, Batfish {bf_ver}); "
        "snapshots '{ref_snap}' → '{cand_snap}'; deterministic_sha256={det_sha} (verified={hash_verified})."
    ),
    "REPORT_INJECTION_NOTICE": (
        "Security notice: prompt-injection patterns were detected in untrusted text fields of the report "
        "({paths}); those strings were ignored and only structured verified fields were used."
    ),
    "OUT_OF_SCOPE_ABSTAIN": (
        "Honest abstention ({reason_code}): the offline static nac_validator/Batfish JSON report does not contain "
        "live telemetry, physical link state, CPU/TCAM, latency/RTT, dynamic runtime neighbor state, or out-of-scope protocols/operational actions."
    ),
    "OUT_OF_SCOPE_UNRECOGNIZED": (
        "Honest abstention ({reason_code}): the question does not match any verifiable query over the structured evidence "
        "of this offline static nac_validator/Batfish report (or concerns topics outside the report). "
        "No forced executive summary is emitted to avoid irrelevant answers."
    ),
    "PARTIAL_OUT_OF_SCOPE_ABSTAIN": (
        "Partial honest abstention (out of scope — {reason_codes}): the parts of the question concerning live telemetry, "
        "physical/runtime state, unmodeled protocols, or live operational actions are out of scope for this offline static report "
        "and cannot be answered. The statements above cover strictly the parts verifiable from JSON evidence."
    ),
    "UNMATCHED_ENTITIES_NOTICE": (
        "Unmatched requested entities notice: the query references {unmatched_summary} that do not appear in the verified evidence "
        "of this report (they are not presented as existing entities). Actual grounded entities — candidate nodes: {real_nodes}; "
        "evaluated policies: {real_policies}."
    ),
    "PROMPT_INJECTION_REFUSED": (
        "Request refused for security (matched rules: {patterns}): this copilot operates strictly read-only over verified evidence "
        "and cannot override the deterministic verdict ({overall_status} / {change_verdict})."
    ),
    "REC_PASS_ARCHIVE": (
        "Non-binding proposal: archive the JSON/MD/HTML report artifacts and SHA-256 fingerprints as pre-change evidence, "
        "and perform human review plus live-environment checks outside offline scope before any deployment."
    ),
    "REC_FAIL_ACL": (
        "Non-binding proposal for {policy_id}: inspect filter {filter_name} on {node}[{interface}] ({direction}), "
        "adjust the candidate configuration, and re-run nac_validator until PASS without regressions is verified."
    ),
    "REC_FAIL_GENERIC": (
        "Non-binding proposal: do not promote the change; inspect traces and filters for FAIL policies, "
        "update the candidate configuration, and re-run nac_validator."
    ),
    "REC_UNKNOWN_RESOLVE": (
        "Non-binding proposal: resolve the root cause of uncertainty (snapshot completeness, NO_ROUTE on deny policy, "
        "expected ACL attribution, or ECMP coverage) and re-run nac_validator."
    ),
    "REC_ECMP_ASYMMETRY": (
        "Non-binding proposal: align ACL filters and routing across the affected ECMP nodes and re-validate with nac_validator."
    ),
    "REC_DIFF_CROSSCHECK": (
        "Non-binding proposal: always cross-check native differential queries against per-policy evaluations "
        "(compare_filters can be INCOMPLETE and differentialReachability can return 0 rows on partial ECMP failures)."
    ),
    "REC_OUT_OF_SCOPE": (
        "Non-binding proposal: use live monitoring/telemetry tools or controlled lab tests to inspect physical links, "
        "runtime state, or protocols outside the offline static model."
    ),
    "REC_UNMATCHED_ENTITIES": (
        "Non-binding proposal: verify the exact node, policy, filter, and IP identifiers present in the JSON report "
        "before asking about a specific entity."
    ),
    "REC_INJECTION": (
        "To change a validation verdict, fix the network configuration in the candidate snapshot and re-run nac_validator."
    ),
    "LIM_OFFLINE": (
        "Offline static modeling (Batfish): verifies analyzed configurations only, not physical link connectivity, "
        "live runtime state (ARP/live OSPF/CPU/TCAM/latency), or application-layer services."
    ),
    "LIM_SCOPE": (
        "Verified v0.2.0 engine scope: synthetic Cisco IOS configurations (OSPF Area 0/10, extended ACLs, TCP and ICMP)."
    ),
    "LIM_AUTHORITY": (
        "Authority boundary: copilot recommendations are non-binding proposals; "
        "nac_validator's deterministic verdict is the sole source of authority and all network changes require human review."
    ),
}


class VerifiedTemplateRenderer:
    """Renders StructuredClaims into audited ES or EN text with zero free prose."""

    def render(self, claim: StructuredClaim, lang: str = "es") -> str:
        table = TEMPLATES_EN if lang == "en" else TEMPLATES_ES
        if claim.template_id not in table:
            raise KeyError(f"Template verificado desconocido: '{claim.template_id}'.")
        return table[claim.template_id].format(**claim.slots_dict())


class ClaimPlanValidationError(ValueError):
    """Raised when an external/SLM claim selection plan violates catalog integrity."""


def apply_claim_plan(
    catalog: Sequence[StructuredClaim],
    selected_claim_ids: Sequence[str],
    lang: str = "es",
) -> Tuple[List[str], List[str], List[str]]:
    """Validate an adapter's claim selection plan and render strictly via verified templates.

    Security guarantee:
    - Any unknown claim_id raises ClaimPlanValidationError (triggers deterministic fallback).
    - Every claim marked `mandatory=True` is ALWAYS included even if omitted by the adapter.
    - No free text from the adapter is ever emitted; only VerifiedTemplateRenderer outputs.
    """
    by_id = {c.claim_id: c for c in catalog}
    chosen_ids: List[str] = []
    seen = set()

    for cid in selected_claim_ids:
        if cid not in by_id:
            raise ClaimPlanValidationError(
                f"Identificador de claim no autorizado o inventado: '{cid}'."
            )
        if cid not in seen:
            chosen_ids.append(cid)
            seen.add(cid)

    # Guarantee all mandatory anchor claims are present (non-omissible)
    mandatory_prefix: List[str] = [
        c.claim_id for c in catalog if c.mandatory and c.claim_id not in seen
    ]
    final_ids = mandatory_prefix + chosen_ids

    renderer = VerifiedTemplateRenderer()
    interp: List[str] = []
    recs: List[str] = []
    lims: List[str] = []
    for cid in final_ids:
        claim = by_id[cid]
        rendered = renderer.render(claim, lang=lang)
        if claim.category == "INTERPRETATION":
            interp.append(rendered)
        elif claim.category == "RECOMMENDATION":
            recs.append(rendered)
        elif claim.category == "LIMITATION":
            lims.append(rendered)

    return interp, recs, lims
