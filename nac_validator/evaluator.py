"""
Evaluador determinista de políticas (PASS / FAIL / UNKNOWN) y clasificación diferencial.

Reglas de ingeniería acumuladas (R3, R4, R5, R6 y observación residual de M03):
1. Identidad del flujo estricta (observación residual M03): exige evidencia suficiente
   de origen (ingress_node, src_ip), destino (dst_ip), protocolo (ip_protocol) y puerto
   (dst_port en TCP, ausente en ICMP) antes de emitir PASS o FAIL. Si falta la cabecera
   efectiva o está incompleta/incoherente -> UNKNOWN.
2. Disposiciones ambiguas o desconocidas (observación residual M03): en políticas 'allow',
   solo las disposiciones de fallo concluyentes (DENIED_IN, DENIED_OUT, NO_ROUTE,
   NULL_ROUTED, LOOP, NEIGHBOR_UNREACHABLE, DELIVERED_TO_SUBNET, EXITS_NETWORK) producen
   FAIL; disposiciones ambiguas/desconocidas (INSUFFICIENT_INFO, NO_TRACE u otras) -> UNKNOWN.
3. Cobertura ECMP (R3): impide PASS con trazas faltantes, TraceCount ausente o incoherente;
   permite FAIL ante contraejemplo concluyente con cobertura parcial si calidad e identidad
   del flujo están verificadas.
4. Atribución ACL (R4): distingue bloqueo general ('any_filter') y ACL concreta
   ('specific_acl': nodo, interfaz, filtro y dirección).
5. Coherencia del veredicto global (R5): implementa las 9 transiciones (PASS/FAIL/UNKNOWN),
   distingue cumplimiento absoluto del candidato e impacto del cambio, muestra regresiones,
   correcciones, preexistentes e incertidumbres simultáneamente, impide PASS cuando existe
   incertidumbre en referencia o candidato, y conserva FAIL global si hay incumplimiento
   candidato demostrado.
6. Consistencia diferencial (R6): distingue resultados de consultas diferenciales nativas
   (incluidos filtros asignados a interfaces Incoming/Outgoing_Filter_Name) del impacto
   observado por política, diferencia estados EXECUTED/SKIPPED/INCOMPLETE/FAILED y evita
   afirmar ausencia absoluta de impacto (usa PASS_NO_OBSERVED_DIFF_IN_SCOPE).
"""

from __future__ import annotations

import json
from typing import Any

from .models import ExpectedAclSpec, PolicySpec

EXPLICIT_FILTER_DENY_DISPOSITIONS = frozenset({"DENIED_IN", "DENIED_OUT"})
PERMITTED_DELIVERY_DISPOSITIONS = frozenset({"ACCEPTED", "DELIVERED_TO_SUBNET", "EXITS_NETWORK"})
CONCLUSIVE_ALLOW_FAIL_DISPOSITIONS = frozenset(
    {
        "DENIED_IN",
        "DENIED_OUT",
        "NO_ROUTE",
        "NULL_ROUTED",
        "LOOP",
        "NEIGHBOR_UNREACHABLE",
        "DELIVERED_TO_SUBNET",
        "EXITS_NETWORK",
    }
)
AMBIGUOUS_OR_ROUTING_LOSS_DISPOSITIONS = frozenset(
    {
        "NO_ROUTE",
        "NEIGHBOR_UNREACHABLE",
        "INSUFFICIENT_INFO",
        "NULL_ROUTED",
        "LOOP",
        "NO_TRACE",
    }
)

TRANSITION_TABLE: dict[tuple[str, str], str] = {
    ("PASS", "PASS"): "UNCHANGED_COMPLIANT",
    ("PASS", "FAIL"): "NEW_REGRESSION",
    ("FAIL", "PASS"): "REMEDIATED",
    ("FAIL", "FAIL"): "PREEXISTING_VIOLATION",
    ("UNKNOWN", "PASS"): "INDETERMINATE_REF_UNKNOWN_CAND_PASS",
    ("UNKNOWN", "FAIL"): "INDETERMINATE_REF_UNKNOWN_CAND_FAIL",
    ("PASS", "UNKNOWN"): "INDETERMINATE_REF_PASS_CAND_UNKNOWN",
    ("FAIL", "UNKNOWN"): "INDETERMINATE_REF_FAIL_CAND_UNKNOWN",
    ("UNKNOWN", "UNKNOWN"): "INDETERMINATE_BOTH_UNKNOWN",
}


def _normalize_trace_bundle(trace_bundle: dict[str, Any]) -> dict[str, Any]:
    """
    Normaliza el bundle de trazas manteniendo información de cobertura (available vs
    retrieved), cabeceras efectivas (incluyendo None si ausentes) y trazas estructuradas.
    """
    flow_records = list(trace_bundle.get("flow_records", []))
    structured_traces: list[dict[str, Any]] = list(trace_bundle.get("structured_traces", []))
    dispositions: list[str] = list(trace_bundle.get("dispositions", []))

    if not structured_traces and flow_records:
        for fr in flow_records:
            structured_traces.extend(fr.get("traces", []))

    if not dispositions and structured_traces:
        dispositions = [str(t.get("disposition", "NO_TRACE")) for t in structured_traces]
    elif not structured_traces and dispositions:
        structured_traces = [
            {
                "disposition": d,
                "hops": [],
                "final_node": None,
                "final_interface": None,
                "deny_attribution": None,
                "permitted_filters": [],
                "text": d,
            }
            for d in dispositions
        ]

    retrieved = len(dispositions)
    raw_available = trace_bundle.get("available_trace_count")
    coverage_issues: list[str] = list(trace_bundle.get("coverage_issues", []))

    if "available_trace_count" not in trace_bundle:
        available: int | None = None
        if retrieved > 0 and "MISSING_TRACE_COUNT" not in coverage_issues:
            coverage_issues.append("MISSING_TRACE_COUNT")
    elif raw_available is None:
        available = None
        if retrieved > 0 and not any(
            c in coverage_issues for c in ("MISSING_TRACE_COUNT", "INVALID_TRACE_COUNT", "INCONSISTENT_TRACE_COUNT")
        ):
            coverage_issues.append("MISSING_TRACE_COUNT")
    elif type(raw_available) is bool or not isinstance(raw_available, int) or raw_available < 0:
        available = None
        if "INVALID_TRACE_COUNT" not in coverage_issues:
            coverage_issues.append("INVALID_TRACE_COUNT")
    else:
        available = raw_available
        if retrieved < available and "TRUNCATED_TRACES" not in coverage_issues:
            coverage_issues.append("TRUNCATED_TRACES")
        elif retrieved > available and "INCONSISTENT_TRACE_COUNT" not in coverage_issues:
            coverage_issues.append("INCONSISTENT_TRACE_COUNT")

    if retrieved == 0 and "EMPTY_RESPONSE" not in coverage_issues and "EMPTY_TRACE_LIST" not in coverage_issues:
        coverage_issues.append("EMPTY_RESPONSE")

    if "coverage_complete" in trace_bundle:
        coverage_complete = bool(trace_bundle["coverage_complete"]) and (
            available is not None and retrieved == available and retrieved > 0 and not coverage_issues
        )
    else:
        coverage_complete = available is not None and retrieved == available and retrieved > 0 and not coverage_issues

    if "effective_headers" in trace_bundle:
        effective_headers: list[dict[str, Any] | None] = list(trace_bundle["effective_headers"])
    elif flow_records:
        effective_headers = [fr.get("effective_header") for fr in flow_records]
    else:
        effective_headers = []

    return {
        "flow_records": flow_records,
        "dispositions": dispositions,
        "structured_traces": structured_traces,
        "retrieved_trace_count": retrieved,
        "available_trace_count": available,
        "coverage_complete": coverage_complete,
        "coverage_issues": sorted(set(coverage_issues)),
        "effective_headers": effective_headers,
    }


def _check_flow_identity(
    policy: PolicySpec,
    effective_headers: list[dict[str, Any] | None],
    flow_records: list[dict[str, Any]],
) -> list[str]:
    """
    Exige evidencia suficiente y coherente de origen, destino, protocolo y puerto
    (cuando corresponda) en TODAS las cabeceras efectivas antes de emitir PASS o FAIL.
    """
    issues: list[str] = []
    if not effective_headers:
        return ["cabecera efectiva ausente: imposible verificar origen, destino, protocolo y puerto"]

    if flow_records and len(effective_headers) != len(flow_records):
        issues.append(
            f"desajuste entre número de flujos ({len(flow_records)}) y cabeceras efectivas ({len(effective_headers)})"
        )

    for idx, hdr in enumerate(effective_headers):
        if not isinstance(hdr, dict):
            issues.append(f"flow[{idx}]: cabecera efectiva ausente (None o no estructurada)")
            continue

        ingress_node = hdr.get("ingress_node")
        if not isinstance(ingress_node, str) or not ingress_node.strip():
            issues.append(f"flow[{idx}].ingress_node ausente")
        elif ingress_node != policy.start_location:
            issues.append(f"flow[{idx}].ingress_node={ingress_node!r} != {policy.start_location!r}")

        src_ip = hdr.get("src_ip")
        if not isinstance(src_ip, str) or not src_ip.strip():
            issues.append(f"flow[{idx}].src_ip ausente")
        elif src_ip != policy.src_ip:
            issues.append(f"flow[{idx}].src_ip={src_ip!r} != {policy.src_ip!r}")

        dst_ip = hdr.get("dst_ip")
        if not isinstance(dst_ip, str) or not dst_ip.strip():
            issues.append(f"flow[{idx}].dst_ip ausente")
        elif dst_ip != policy.dst_ip:
            issues.append(f"flow[{idx}].dst_ip={dst_ip!r} != {policy.dst_ip!r}")

        ip_proto = hdr.get("ip_protocol")
        if not isinstance(ip_proto, str) or not ip_proto.strip():
            issues.append(f"flow[{idx}].ip_protocol ausente")
        elif ip_proto.upper() != policy.protocol:
            issues.append(f"flow[{idx}].ip_protocol={ip_proto!r} != {policy.protocol!r}")

        dst_port = hdr.get("dst_port")
        if policy.protocol == "TCP":
            if type(dst_port) is not int:
                issues.append(f"flow[{idx}].dst_port ausente o no entero para TCP ({dst_port!r})")
            elif dst_port != policy.dst_port:
                issues.append(f"flow[{idx}].dst_port={dst_port!r} != {policy.dst_port!r}")
        elif policy.protocol == "ICMP":
            if dst_port is not None:
                issues.append(f"flow[{idx}].dst_port inesperado en ICMP ({dst_port!r})")

    return issues


def _format_acl_ref(acl: dict[str, Any] | ExpectedAclSpec) -> str:
    if isinstance(acl, ExpectedAclSpec):
        return f"{acl.node}[{acl.interface}]/{acl.filter_name}({acl.direction})"
    return f"{acl.get('node')}[{acl.get('interface')}]/{acl.get('filter_name')}({acl.get('direction')})"


def _is_complete_attribution(attr: dict[str, Any] | None) -> bool:
    if not isinstance(attr, dict):
        return False
    return bool(
        attr.get("node")
        and attr.get("interface")
        and attr.get("filter_name")
        and attr.get("direction") in {"in", "out"}
    )


def _matches_expected_acl(attr: dict[str, Any] | None, expected: ExpectedAclSpec) -> bool:
    if not _is_complete_attribution(attr):
        return False
    assert attr is not None
    return (
        attr["node"] == expected.node
        and attr["interface"] == expected.interface
        and attr["filter_name"] == expected.filter_name
        and attr["direction"] == expected.direction
    )


def _dedupe_dicts(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            out.append(item)
    out.sort(key=lambda d: json.dumps(d, sort_keys=True, ensure_ascii=False))
    return out


def evaluate_policy_on_snapshot(
    policy: PolicySpec,
    completeness: dict[str, Any],
    trace_bundle: dict[str, Any],
) -> dict[str, Any]:
    """
    Evalúa una política individual sobre un snapshot concreto aplicando R3 (cobertura ECMP),
    observación residual M03 (identidad estricta del flujo y disposiciones ambiguas -> UNKNOWN)
    y R4 (atribución estructurada de bloqueos ACL).
    """
    norm = _normalize_trace_bundle(trace_bundle)
    flow_records = norm["flow_records"]
    dispositions = norm["dispositions"]
    structured_traces = norm["structured_traces"]
    retrieved = norm["retrieved_trace_count"]
    available = norm["available_trace_count"]
    coverage_complete = norm["coverage_complete"]
    coverage_issues = norm["coverage_issues"]
    effective_headers = norm["effective_headers"]
    unique_dispositions = sorted(set(dispositions))

    observed_deny_filters = _dedupe_dicts(
        [t["deny_attribution"] for t in structured_traces if isinstance(t.get("deny_attribution"), dict)]
    )
    observed_final_nodes = sorted(
        {str(t["final_node"]) for t in structured_traces if t.get("final_node") is not None}
    )

    header_issues = _check_flow_identity(policy, effective_headers, flow_records) if retrieved > 0 else []
    flow_identity_verified = retrieved > 0 and len(header_issues) == 0

    def _result(status: str, reason: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": status,
            "reason": reason,
            "trace_count": retrieved,
            "retrieved_trace_count": retrieved,
            "available_trace_count": available,
            "coverage_complete": coverage_complete,
            "coverage_issues": coverage_issues,
            "flow_identity_verified": flow_identity_verified,
            "flow_identity_issues": header_issues,
            "effective_headers": effective_headers,
            "observed_final_nodes": observed_final_nodes,
            "observed_deny_filters": observed_deny_filters,
            "dispositions": dispositions,
            "unique_dispositions": unique_dispositions,
            "all_traces_consistent": len(unique_dispositions) == 1,
        }
        if extra:
            payload.update(extra)
        return payload

    # 1. Compuerta de calidad del modelo (completeness) -> UNKNOWN
    if not completeness.get("complete", False):
        issue_codes = [i.get("code", "UNKNOWN_ISSUE") for i in completeness.get("issues", [])]
        return _result(
            "UNKNOWN",
            (
                f"Snapshot '{completeness.get('snapshot')}' incompleto o con advertencias "
                f"de parsing relevantes ({', '.join(issue_codes)}). No se emite PASS/FAIL."
            ),
        )

    # 2. Respuesta vacía / sin trazas recuperadas -> UNKNOWN
    if retrieved == 0:
        return _result(
            "UNKNOWN",
            "No se obtuvo ninguna traza del motor para el flujo especificado.",
        )

    # 3. Verificación estricta de identidad del flujo (cabecera efectiva presente, completa y coherente)
    if header_issues:
        return _result(
            "UNKNOWN",
            f"Identidad del flujo efectiva incoherente o incompleta respecto a la política solicitada: {'; '.join(header_issues)}.",
        )

    # 4. Incoherencias graves de metadatos de cobertura (TraceCount inválido o retrieved > available) -> UNKNOWN
    incoherent_issues = [i for i in coverage_issues if i in {"INVALID_TRACE_COUNT", "INCONSISTENT_TRACE_COUNT"}]
    if incoherent_issues:
        return _result(
            "UNKNOWN",
            (
                f"Inconsistencia de cobertura en TraceCount ({', '.join(incoherent_issues)}): "
                f"trazas recuperadas={retrieved}, disponibles={available}."
            ),
        )

    partial_suffix = (
        ""
        if coverage_complete
        else f" [evidencia parcial: recuperadas={retrieved}, disponibles={available}, incidencias={coverage_issues}]"
    )

    # 5. Evaluación de política 'allow'
    if policy.expected_action == "allow":
        conclusive_fail_disps = [d for d in dispositions if d in CONCLUSIVE_ALLOW_FAIL_DISPOSITIONS]
        ambiguous_disps = [
            d for d in dispositions if d != "ACCEPTED" and d not in CONCLUSIVE_ALLOW_FAIL_DISPOSITIONS
        ]
        wrong_dst_nodes: list[str] = []
        if policy.expected_dst_node is not None:
            for t in structured_traces:
                if t["disposition"] == "ACCEPTED":
                    fn = t.get("final_node")
                    if fn is not None and fn != policy.expected_dst_node:
                        wrong_dst_nodes.append(str(fn))

        # Contraejemplo concluyente: disposición de fallo demostrable o nodo destino incorrecto -> FAIL
        if conclusive_fail_disps:
            accepted_count = sum(1 for d in dispositions if d == "ACCEPTED")
            if accepted_count > 0:
                reason = (
                    f"Fallo parcial multicamino (ECMP): {accepted_count}/{retrieved} trazas ACCEPTED, "
                    f"pero {len(conclusive_fail_disps)}/{retrieved} fallaron de forma concluyente "
                    f"({sorted(set(conclusive_fail_disps))}).{partial_suffix}"
                )
            else:
                reason = (
                    f"Tráfico permitido esperado pero ninguna traza fue ACCEPTED "
                    f"(disposiciones concluyentes observadas: {sorted(set(conclusive_fail_disps))}).{partial_suffix}"
                )
            return _result("FAIL", reason)

        if wrong_dst_nodes:
            return _result(
                "FAIL",
                (
                    f"Identidad del destino incumplida: se esperaba aceptación en '{policy.expected_dst_node}', "
                    f"pero se observó aceptación en {sorted(set(wrong_dst_nodes))}.{partial_suffix}"
                ),
            )

        # Disposiciones ambiguas o desconocidas (ej. INSUFFICIENT_INFO, NO_TRACE) -> UNKNOWN (nunca FAIL ni PASS)
        if ambiguous_disps:
            return _result(
                "UNKNOWN",
                (
                    f"Disposición ambigua o desconocida sin contraejemplo concluyente en política allow: "
                    f"{sorted(set(ambiguous_disps))} ({len(ambiguous_disps)}/{retrieved} trazas).{partial_suffix}"
                ),
            )

        # Todas las trazas recuperadas fueron ACCEPTED; para emitir PASS se exige cobertura completa
        if not coverage_complete:
            return _result(
                "UNKNOWN",
                (
                    f"Cobertura insuficiente de trazas ECMP para emitir PASS: recuperadas {retrieved} "
                    f"de {available if available is not None else 'desconocidas'} "
                    f"({', '.join(coverage_issues)})."
                ),
            )

        if policy.expected_dst_node is not None:
            missing_dst_node = any(t.get("final_node") is None for t in structured_traces)
            if missing_dst_node:
                return _result(
                    "UNKNOWN",
                    (
                        f"No se pudo verificar la identidad del nodo destino esperado "
                        f"'{policy.expected_dst_node}' en todas las trazas."
                    ),
                )

        return _result(
            "PASS",
            f"Todas las trazas ({retrieved}/{available}) terminaron en ACCEPTED"
            + (f" en destino '{policy.expected_dst_node}'." if policy.expected_dst_node else "."),
        )

    # 6. Evaluación de política 'deny' (R4)
    deny_mode = policy.effective_deny_mode
    expected_acl = policy.expected_acl

    # 6a. Contraejemplo concluyente: tráfico permitido/entregado -> FAIL
    permitted_traces = [d for d in dispositions if d in PERMITTED_DELIVERY_DISPOSITIONS]
    if permitted_traces:
        return _result(
            "FAIL",
            (
                f"Vulneración de política de bloqueo: {len(permitted_traces)}/{retrieved} trazas "
                f"permitidas ({sorted(set(permitted_traces))}); disposiciones totales: {unique_dispositions}.{partial_suffix}"
            ),
        )

    # 6b. En specific_acl, si la ACL exigida PERMITIÓ explícitamente el flujo -> FAIL
    if deny_mode == "specific_acl" and expected_acl is not None:
        bypassed_by_expected = [
            t
            for t in structured_traces
            if any(_matches_expected_acl(pf, expected_acl) for pf in t.get("permitted_filters", []))
        ]
        if bypassed_by_expected:
            obs_str = ", ".join(_format_acl_ref(f) for f in observed_deny_filters) or "ninguno"
            return _result(
                "FAIL",
                (
                    f"La ACL exigida {_format_acl_ref(expected_acl)} PERMITIÓ explícitamente el tráfico en "
                    f"{len(bypassed_by_expected)}/{retrieved} trazas (bloqueo posterior observado: {obs_str}).{partial_suffix}"
                ),
            )

    # 6c. NO_ROUTE o disposiciones ambiguas/desconocidas -> UNKNOWN
    if not all(d in EXPLICIT_FILTER_DENY_DISPOSITIONS for d in dispositions):
        return _result(
            "UNKNOWN",
            (
                f"No se puede confirmar cumplimiento del bloqueo por filtro/ACL: disposiciones "
                f"observadas {unique_dispositions} (NO_ROUTE o disposición ambigua no "
                f"constituye prueba suficiente de bloqueo por política).{partial_suffix}"
            ),
        )

    # 6d. Cobertura completa exigida para emitir PASS
    if not coverage_complete:
        return _result(
            "UNKNOWN",
            (
                f"Cobertura insuficiente de trazas ECMP para confirmar bloqueo total: recuperadas {retrieved} "
                f"de {available if available is not None else 'desconocidas'} "
                f"({', '.join(coverage_issues)})."
            ),
        )

    # 6e. Modo bloqueo general por filtro ('any_filter') -> PASS
    if deny_mode == "any_filter":
        obs_str = ", ".join(_format_acl_ref(f) for f in observed_deny_filters)
        suffix = f" [filtros observados: {obs_str}]" if obs_str else ""
        return _result(
            "PASS",
            f"Bloqueo explícito verificado por filtro en todas las trazas ({retrieved}/{available}: {unique_dispositions}).{suffix}",
        )

    # 6f. Modo ACL concreta exigida ('specific_acl')
    assert expected_acl is not None
    unattributable = [t for t in structured_traces if not _is_complete_attribution(t.get("deny_attribution"))]
    if unattributable:
        return _result(
            "UNKNOWN",
            (
                f"Bloqueo no atribuible en {len(unattributable)}/{retrieved} trazas: falta evidencia "
                f"estructurada completa (nodo, interfaz, filtro y dirección) para verificar la ACL exigida "
                f"{_format_acl_ref(expected_acl)}."
            ),
        )

    other_acl_traces = [t for t in structured_traces if not _matches_expected_acl(t.get("deny_attribution"), expected_acl)]
    if other_acl_traces:
        obs_other = _dedupe_dicts([t["deny_attribution"] for t in other_acl_traces if t.get("deny_attribution")])
        obs_str = ", ".join(_format_acl_ref(f) for f in obs_other)
        return _result(
            "UNKNOWN",
            (
                f"Tráfico bloqueado por otro filtro antes de poder verificar la ACL exigida "
                f"{_format_acl_ref(expected_acl)}: filtro(s) realmente observado(s) en "
                f"{len(other_acl_traces)}/{retrieved} trazas: {obs_str}."
            ),
        )

    return _result(
        "PASS",
        (
            f"Bloqueo verificado en la ACL exigida {_format_acl_ref(expected_acl)} "
            f"en todas las trazas ({retrieved}/{available})."
        ),
    )


def classify_policy_transition(ref_status: str, cand_status: str) -> str:
    """
    Clasifica las 9 combinaciones posibles de (PASS, FAIL, UNKNOWN) entre referencia y candidato (R5).
    """
    return TRANSITION_TABLE.get((ref_status, cand_status), "INDETERMINATE_UNKNOWN_TRANSITION")


def _policy_behavior_changed(pol_result: dict[str, Any]) -> bool:
    """Detecta si hubo cambio observable en estado, disposiciones o atribución de una política."""
    ref = pol_result.get("reference", {})
    cand = pol_result.get("candidate", {})
    if ref.get("status") != cand.get("status"):
        return True
    if ref.get("dispositions") != cand.get("dispositions"):
        return True
    if ref.get("observed_deny_filters") != cand.get("observed_deny_filters"):
        return True
    if ref.get("observed_final_nodes") != cand.get("observed_final_nodes"):
        return True
    return False


def summarize_overall_verdict(
    ref_completeness: dict[str, Any],
    cand_completeness: dict[str, Any],
    policy_results: list[dict[str, Any]],
    differential_summary: dict[str, Any],
) -> dict[str, Any]:
    """
    Calcula el veredicto global ('PASS' | 'FAIL' | 'UNKNOWN') y la clasificación
    del cambio aplicando R5 (coherencia global en las 9 transiciones, coexistencia
    de impactos e incertidumbres, distinción cumplimiento absoluto vs. impacto) y
    R6 (diferencias nativas incluyendo filtros en interfaces vs. impacto por política,
    estados de consultas y redacción honesta de alcance).
    """
    ref_complete = bool(ref_completeness.get("complete", False))
    cand_complete = bool(cand_completeness.get("complete", False))

    ref_statuses = [p["reference"]["status"] for p in policy_results]
    cand_statuses = [p["candidate"]["status"] for p in policy_results]

    ref_counts = {
        "PASS": sum(1 for s in ref_statuses if s == "PASS"),
        "FAIL": sum(1 for s in ref_statuses if s == "FAIL"),
        "UNKNOWN": sum(1 for s in ref_statuses if s == "UNKNOWN"),
    }
    cand_counts = {
        "PASS": sum(1 for s in cand_statuses if s == "PASS"),
        "FAIL": sum(1 for s in cand_statuses if s == "FAIL"),
        "UNKNOWN": sum(1 for s in cand_statuses if s == "UNKNOWN"),
    }

    # Cumplimiento absoluto independiente de cada snapshot
    if not cand_complete:
        candidate_compliance_status = "UNKNOWN"
    elif cand_counts["FAIL"] > 0:
        candidate_compliance_status = "FAIL"
    elif cand_counts["UNKNOWN"] > 0:
        candidate_compliance_status = "UNKNOWN"
    else:
        candidate_compliance_status = "PASS"

    if not ref_complete:
        reference_compliance_status = "UNKNOWN"
    elif ref_counts["FAIL"] > 0:
        reference_compliance_status = "FAIL"
    elif ref_counts["UNKNOWN"] > 0:
        reference_compliance_status = "UNKNOWN"
    else:
        reference_compliance_status = "PASS"

    # Listas simultáneas de impactos e incertidumbres (pueden coexistir)
    new_regressions = [
        p["id"] for p in policy_results if p["reference"]["status"] == "PASS" and p["candidate"]["status"] == "FAIL"
    ]
    remediated_policies = [
        p["id"] for p in policy_results if p["reference"]["status"] == "FAIL" and p["candidate"]["status"] == "PASS"
    ]
    preexisting_violations = [
        p["id"] for p in policy_results if p["reference"]["status"] == "FAIL" and p["candidate"]["status"] == "FAIL"
    ]
    unchanged_compliant = [
        p["id"] for p in policy_results if p["reference"]["status"] == "PASS" and p["candidate"]["status"] == "PASS"
    ]
    candidate_unknown_policies = [p["id"] for p in policy_results if p["candidate"]["status"] == "UNKNOWN"]
    reference_unknown_policies = [p["id"] for p in policy_results if p["reference"]["status"] == "UNKNOWN"]
    indeterminate_comparisons = [
        p["id"]
        for p in policy_results
        if p["reference"]["status"] == "UNKNOWN" or p["candidate"]["status"] == "UNKNOWN"
    ]

    # R6: Distinción entre diferencias nativas de Batfish e impacto observado por política
    iface_diff = differential_summary.get("interface_properties_differential", {})
    filter_attach_count = int(
        differential_summary.get(
            "filter_attachment_changes_count",
            iface_diff.get("filter_attachment_changes_count", len(iface_diff.get("filter_attachment_changes", []))),
        )
    )
    func_iface_count = int(
        differential_summary.get(
            "functional_interface_changes_count",
            iface_diff.get(
                "functional_interface_changes_count", len(iface_diff.get("functional_interface_changes", []))
            ),
        )
    )

    functional_diff_sources: list[str] = []
    if differential_summary.get("total_differential_reachability_rows", 0) > 0:
        functional_diff_sources.append("differential_reachability")
    if differential_summary.get("compare_filters_row_count", 0) > 0:
        functional_diff_sources.append("compare_filters")
    if differential_summary.get("routes_diff_row_count", 0) > 0:
        functional_diff_sources.append("routes_differential")
    if filter_attach_count > 0:
        functional_diff_sources.append("interface_filter_attachment_changes")
    if func_iface_count > 0:
        functional_diff_sources.append("interface_functional_changes")

    native_differential_diff_detected = len(functional_diff_sources) > 0
    policy_impact_detected = any(_policy_behavior_changed(p) for p in policy_results)
    if policy_impact_detected:
        functional_diff_sources.append("policy_behavior_changes")

    has_functional_diff = native_differential_diff_detected or policy_impact_detected

    # Estado de consultas diferenciales (EXECUTED / SKIPPED / INCOMPLETE / FAILED)
    query_statuses = differential_summary.get("query_statuses", {})
    failed_differential_queries = sorted(
        qname for qname, qinfo in query_statuses.items() if qinfo.get("status") == "FAILED"
    )
    incomplete_or_skipped_differential_queries = sorted(
        qname for qname, qinfo in query_statuses.items() if qinfo.get("status") in {"INCOMPLETE", "SKIPPED"}
    )

    has_uncertainties = bool(
        not ref_complete
        or not cand_complete
        or candidate_unknown_policies
        or reference_unknown_policies
        or failed_differential_queries
    )

    # Reglas R5/R6 para el veredicto global
    if not cand_complete:
        overall_status = "UNKNOWN"
        change_verdict = "UNKNOWN_INCOMPLETE_CANDIDATE"
        impact_statement = (
            "Snapshot candidato incompleto o con advertencias relevantes: no es posible concluir "
            "cumplimiento ni impacto del cambio."
        )
    elif cand_counts["FAIL"] > 0:
        # Un incumplimiento candidato demostrado produce FAIL global, conservando incertidumbres existentes
        overall_status = "FAIL"
        if new_regressions and remediated_policies:
            change_verdict = "FAIL_NEW_REGRESSION_WITH_REMEDIATIONS"
            impact_statement = (
                f"Incumplimiento demostrado en candidato con impacto mixto: regresiones nuevas "
                f"{new_regressions} y correcciones simultáneas {remediated_policies}."
            )
        elif new_regressions:
            change_verdict = "FAIL_NEW_REGRESSION"
            impact_statement = f"Regresión(es) nueva(s) demostrada(s) en candidato: {new_regressions}."
        elif preexisting_violations and not indeterminate_comparisons:
            change_verdict = "FAIL_PREEXISTING_VIOLATION"
            impact_statement = (
                f"Incumplimiento(s) preexistente(s) sin corregir en candidato: {preexisting_violations}."
            )
        elif preexisting_violations:
            change_verdict = "FAIL_PREEXISTING_VIOLATION_WITH_UNCERTAINTIES"
            impact_statement = (
                f"Incumplimiento(s) preexistente(s) {preexisting_violations} coexistiendo con "
                f"comparaciones indeterminadas {indeterminate_comparisons}."
            )
        else:
            change_verdict = "FAIL_NON_COMPLIANT_INDETERMINATE_BASELINE"
            impact_statement = (
                "Incumplimiento demostrado en candidato con línea base de referencia indeterminada "
                f"(referencia UNKNOWN en {reference_unknown_policies})."
            )
        if has_uncertainties:
            impact_statement += " Existen incertidumbres adicionales registradas en el informe."
    elif cand_counts["UNKNOWN"] > 0:
        overall_status = "UNKNOWN"
        change_verdict = "UNKNOWN_POLICY_INDETERMINATE"
        impact_statement = (
            f"Sin incumplimientos demostrados, pero existen políticas indeterminadas en candidato: "
            f"{candidate_unknown_policies}."
        )
    elif not ref_complete:
        overall_status = "UNKNOWN"
        change_verdict = "UNKNOWN_INCOMPLETE_REFERENCE"
        impact_statement = (
            "El candidato cumple todas las políticas evaluadas, pero el snapshot de referencia "
            "está incompleto: la comparación diferencial es indeterminada."
        )
    elif reference_unknown_policies:
        overall_status = "UNKNOWN"
        change_verdict = "UNKNOWN_REFERENCE_POLICY_INDETERMINATE"
        impact_statement = (
            "El candidato cumple todas las políticas evaluadas (cumplimiento absoluto PASS), "
            f"pero la referencia es UNKNOWN en {reference_unknown_policies}: no se puede certificar "
            "PASS global sobre una comparación indeterminada."
        )
    elif failed_differential_queries:
        overall_status = "UNKNOWN"
        change_verdict = "UNKNOWN_DIFFERENTIAL_QUERY_FAILED"
        impact_statement = (
            f"El candidato cumple las políticas evaluadas, pero fallaron consultas diferenciales "
            f"obligatorias: {failed_differential_queries}."
        )
    else:
        overall_status = "PASS"
        if remediated_policies:
            change_verdict = "PASS_REMEDIATED"
            impact_statement = (
                f"Todas las políticas cumplen en candidato con corrección(es) verificada(s): "
                f"{remediated_policies}."
            )
        elif has_functional_diff:
            change_verdict = "PASS_COMPLIANT_WITH_CHANGES"
            impact_statement = (
                "Todas las políticas cumplen en ambos snapshots, con diferencias funcionales observadas "
                f"dentro del alcance consultado ({functional_diff_sources})."
            )
        else:
            change_verdict = "PASS_NO_OBSERVED_DIFF_IN_SCOPE"
            impact_statement = (
                "Todas las políticas cumplen en ambos snapshots y no se observaron diferencias funcionales "
                "dentro del alcance consultado (esto no demuestra ausencia absoluta de impacto fuera del alcance)."
            )

    return {
        "overall_status": overall_status,
        "change_verdict": change_verdict,
        "candidate_compliance_status": candidate_compliance_status,
        "reference_compliance_status": reference_compliance_status,
        "change_impact_statement": impact_statement,
        "policy_status_counts": cand_counts,
        "reference_policy_status_counts": ref_counts,
        "reference_complete": ref_complete,
        "candidate_complete": cand_complete,
        "has_uncertainties": has_uncertainties,
        "has_functional_diff": has_functional_diff,
        "native_differential_diff_detected": native_differential_diff_detected,
        "policy_impact_detected": policy_impact_detected,
        "functional_diff_sources": functional_diff_sources,
        "failed_differential_queries": failed_differential_queries,
        "incomplete_or_skipped_differential_queries": incomplete_or_skipped_differential_queries,
        "new_regressions": new_regressions,
        "preexisting_violations": preexisting_violations,
        "remediated_policies": remediated_policies,
        "unchanged_compliant": unchanged_compliant,
        "unknown_policies": candidate_unknown_policies,
        "candidate_unknown_policies": candidate_unknown_policies,
        "reference_unknown_policies": reference_unknown_policies,
        "indeterminate_comparisons": indeterminate_comparisons,
    }
