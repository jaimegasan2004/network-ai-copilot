"""
Generador de informes HTML autocontenidos directamente a partir del JSON emitido por nac_validator.

Principios de diseño (NAC-MVP-M05):
- 100 % local y autocontenido: HTML, CSS y JavaScript embebidos, sin CDN ni recursos externos.
- Solo lectura / sin recálculo: la interfaz representa fielmente el JSON del motor y nunca
  recalcula ni altera veredictos, clasificaciones ni métricas.
- Protección estricta frente a inyección HTML/XSS: escape sistemático con html.escape(..., quote=True),
  serialización JSON segura para <script type="application/json">, cero manejadores inline,
  cero innerHTML/eval y Content-Security-Policy local restrictiva.
- Determinismo verificable: excluye metadatos efímeros (run_id, timings, IDs temporales) del
  renderizado para que ejecuciones consecutivas con las mismas entradas produzcan HTML idéntico.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def _esc(value: Any) -> str:
    if value is None:
        return "—"
    return html.escape(str(value), quote=True)


def _safe_json_for_script(data: Any) -> str:
    """Serializa JSON escapando caracteres peligrosos para embeber en <script type='application/json'>."""
    raw = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _status_cls(status: str | None) -> str:
    s = str(status or "").upper()
    if s == "PASS":
        return "badge-pass"
    if s == "FAIL":
        return "badge-fail"
    if s == "UNKNOWN":
        return "badge-unknown"
    return "badge-neutral"


def _transition_cls(transition: str | None) -> str:
    t = str(transition or "").upper()
    if t == "NEW_REGRESSION":
        return "badge-fail"
    if t == "REMEDIATED":
        return "badge-remediated"
    if t == "PREEXISTING_VIOLATION":
        return "badge-warn-dark"
    if t == "UNCHANGED_COMPLIANT":
        return "badge-pass"
    if "INDETERMINATE" in t or "UNKNOWN" in t:
        return "badge-unknown"
    return "badge-neutral"


def _query_status_cls(qstatus: str | None) -> str:
    s = str(qstatus or "").upper()
    if s == "EXECUTED":
        return "badge-pass"
    if s in ("INCOMPLETE", "SKIPPED"):
        return "badge-unknown"
    if s == "FAILED":
        return "badge-fail"
    return "badge-neutral"


def _disp_cls(disp: str | None) -> str:
    d = str(disp or "").upper()
    if d == "ACCEPTED":
        return "disp-accepted"
    if d in ("DENIED_IN", "DENIED_OUT"):
        return "disp-denied"
    if d in ("NO_ROUTE", "NULL_ROUTED", "NEIGHBOR_UNREACHABLE", "DELIVERED_TO_SUBNET", "EXITS_NETWORK"):
        return "disp-noroute"
    return "disp-other"


def _fmt_acl_str(acl: dict[str, Any] | None) -> str:
    if not acl:
        return "—"
    return f"{acl.get('node')}[{acl.get('interface')}] / {acl.get('filter_name')} ({acl.get('direction')})"


def _policy_dom_id(index: int) -> str:
    return f"policy-detail-{index}"


def _render_policy_jump_chips(
    ids: list[str],
    id_to_dom: dict[str, str],
    chip_cls: str,
    empty_label: str = "Ninguna",
) -> str:
    if not ids:
        return f'<span class="muted">{_esc(empty_label)}</span>'
    parts: list[str] = []
    for pid in ids:
        target = id_to_dom.get(pid)
        if target:
            parts.append(
                f'<a class="policy-chip {chip_cls}" href="#{_esc(target)}" '
                f'data-jump-target="{_esc(target)}">{_esc(pid)}</a>'
            )
        else:
            parts.append(f'<span class="policy-chip {chip_cls}">{_esc(pid)}</span>')
    return " ".join(parts)


def _render_structured_traces(
    flows: list[dict[str, Any]],
    fallback_traces: list[str],
    side_label: str,
) -> str:
    if flows:
        blocks: list[str] = []
        for f_idx, fr in enumerate(flows, start=1):
            avail = fr.get("available_trace_count")
            avail_txt = str(avail) if avail is not None else "?"
            ret = fr.get("retrieved_trace_count", len(fr.get("traces", [])))
            cov_ok = fr.get("coverage_complete")
            cov_badge = (
                '<span class="badge badge-pass">COBERTURA COMPLETA</span>'
                if cov_ok
                else f'<span class="badge badge-unknown">COBERTURA {_esc(fr.get("coverage_status", "INCOMPLETA"))}</span>'
            )
            hdr = fr.get("effective_header")
            if isinstance(hdr, dict):
                port_s = f":{hdr.get('dst_port')}" if hdr.get("dst_port") is not None else ""
                hdr_html = (
                    f'<div class="meta-line"><strong>Cabecera efectiva:</strong> '
                    f'<code>ingress={_esc(hdr.get("ingress_node"))}</code> · '
                    f'<code>{_esc(hdr.get("src_ip"))} &rarr; {_esc(hdr.get("dst_ip"))}{_esc(port_s)}</code> · '
                    f'<code>{_esc(hdr.get("ip_protocol"))}</code></div>'
                )
            else:
                hdr_html = '<div class="meta-line"><span class="badge badge-unknown">CABECERA EFECTIVA AUSENTE</span></div>'

            traces_html: list[str] = []
            for t_idx, tr in enumerate(fr.get("traces", []), start=1):
                disp = tr.get("disposition", "NO_TRACE")
                hops = tr.get("hops") or []
                hop_pills = " <span class=\"hop-arrow\">&rarr;</span> ".join(
                    f'<span class="hop-pill">{_esc(h)}</span>' for h in hops
                )
                if not hop_pills:
                    hop_pills = '<span class="muted">Sin saltos estructurados</span>'

                deny_attr = tr.get("deny_attribution")
                acl_info_parts: list[str] = []
                if deny_attr:
                    acl_info_parts.append(
                        f'<span class="acl-pill acl-deny">Bloqueo ACL: {_esc(_fmt_acl_str(deny_attr))}</span>'
                    )
                perm_filters = tr.get("permitted_filters") or []
                for pf in perm_filters:
                    acl_info_parts.append(
                        f'<span class="acl-pill acl-permit">Permitido por: {_esc(_fmt_acl_str(pf))}</span>'
                    )
                if tr.get("final_node"):
                    fin_if = f"[{tr['final_interface']}]" if tr.get("final_interface") else ""
                    acl_info_parts.append(
                        f'<span class="acl-pill acl-final">Nodo final: {_esc(tr["final_node"])}{_esc(fin_if)}</span>'
                    )
                acl_row = f'<div class="trace-meta-pills">{" ".join(acl_info_parts)}</div>' if acl_info_parts else ""
                raw_text = tr.get("text") or ""
                raw_block = (
                    f'<details class="raw-trace"><summary>Ver traza completa Batfish</summary>'
                    f'<pre>{_esc(raw_text)}</pre></details>'
                    if raw_text
                    else ""
                )
                traces_html.append(
                    f'<div class="trace-item">'
                    f'<div class="trace-head">'
                    f'<span class="trace-num">Camino #{t_idx}</span>'
                    f'<span class="disp-badge {_disp_cls(disp)}">{_esc(disp)}</span>'
                    f'<div class="hop-chain">{hop_pills}</div>'
                    f'</div>'
                    f'{acl_row}'
                    f'{raw_block}'
                    f'</div>'
                )

            if not traces_html:
                traces_html.append('<div class="muted">Sin trazas devueltas para este flujo.</div>')

            blocks.append(
                f'<div class="flow-box">'
                f'<div class="flow-box-head">'
                f'<span><strong>{_esc(side_label)} · Flujo {f_idx}</strong> (trazas {ret}/{avail_txt})</span>'
                f'{cov_badge}'
                f'</div>'
                f'{hdr_html}'
                f'{"".join(traces_html)}'
                f'</div>'
            )
        return "".join(blocks)

    if fallback_traces:
        items = []
        for idx, tr_txt in enumerate(fallback_traces, start=1):
            first_line = tr_txt.splitlines()[0] if tr_txt else "—"
            items.append(
                f'<div class="trace-item">'
                f'<div class="trace-head"><span class="trace-num">Traza #{idx}</span>'
                f'<span class="disp-badge {_disp_cls(first_line)}">{_esc(first_line)}</span></div>'
                f'<details class="raw-trace"><summary>Ver texto de traza</summary><pre>{_esc(tr_txt)}</pre></details>'
                f'</div>'
            )
        return "".join(items)

    return f'<div class="empty-box">Sin trazas registradas para {_esc(side_label)}.</div>'


def _render_completeness_card(title: str, comp: dict[str, Any]) -> str:
    is_ok = bool(comp.get("complete"))
    badge = '<span class="badge badge-pass">COMPLETO</span>' if is_ok else '<span class="badge badge-unknown">INCOMPLETO</span>'
    issues = comp.get("issues") or []
    issues_html = ""
    if issues:
        rows = []
        for iss in issues:
            sev = str(iss.get("severity", "INFO")).upper()
            scls = "badge-fail" if sev in ("CRITICAL", "ERROR") else "badge-unknown"
            rows.append(
                f'<li><span class="badge {scls}">{_esc(sev)}</span> '
                f'<code>{_esc(iss.get("code"))}</code>: {_esc(iss.get("details"))}</li>'
            )
        issues_html = f'<ul class="issue-list">{"".join(rows)}</ul>'
    else:
        issues_html = '<div class="muted small">Sin incidencias de completitud ni parsing.</div>'

    present_nodes = comp.get("present_nodes") or []
    missing_nodes = comp.get("missing_nodes") or []
    missing_filters = comp.get("missing_filters") or []
    disconnected = comp.get("disconnected_hosts") or []
    bad_parse_files = comp.get("bad_parse_files") or []

    bad_files_html = ""
    if bad_parse_files:
        bf_items = "".join(
            f'<li><span class="badge badge-fail">{_esc(bf.get("status", "UNKNOWN"))}</span> '
            f'<code>{_esc(bf.get("file"))}</code> <span class="muted">({_esc(bf.get("format"))})</span></li>'
            for bf in bad_parse_files
        )
        bad_files_html = (
            f'<div class="mt-sm"><strong class="small">Archivos con parsing distinto de PASSED ({len(bad_parse_files)}):</strong>'
            f'<ul class="issue-list">{bf_items}</ul></div>'
        )

    return f"""
    <div class="card">
      <div class="card-head">
        <h3>{_esc(title)} · <code>{_esc(comp.get('snapshot'))}</code></h3>
        {badge}
      </div>
      <div class="kv-grid">
        <div><span class="kv-label">Nodos presentes</span><span class="kv-val">{len(present_nodes)}</span></div>
        <div><span class="kv-label">Nodos faltantes</span><span class="kv-val">{_esc(', '.join(missing_nodes) if missing_nodes else '0')}</span></div>
        <div><span class="kv-label">Filtros faltantes</span><span class="kv-val">{len(missing_filters)}</span></div>
        <div><span class="kv-label">Hosts desconectados</span><span class="kv-val">{_esc(', '.join(disconnected) if disconnected else '0')}</span></div>
        <div><span class="kv-label">Archivos parsing ≠ PASSED</span><span class="kv-val">{len(bad_parse_files)}</span></div>
        <div><span class="kv-label">Parse warnings relevantes</span><span class="kv-val">{_esc(comp.get('relevant_parse_warnings_count', 0))}</span></div>
        <div><span class="kv-label">initIssues / undefinedRefs</span><span class="kv-val">{_esc(comp.get('init_issues_count', 0))} / {_esc(comp.get('undefined_references_count', 0))}</span></div>
      </div>
      {bad_files_html}
      <div class="mt-sm">{issues_html}</div>
    </div>
    """


def render_html_report(report: dict[str, Any]) -> str:
    """
    Genera un documento HTML5 completamente autocontenido desde el diccionario JSON
    producido por `validate_change(...)`. No recalcula ni altera ningún veredicto.
    """
    if not isinstance(report, dict) or "result" not in report or "metadata" not in report:
        raise ValueError("El informe JSON debe contener las secciones obligatorias 'metadata' y 'result'.")

    meta = report.get("metadata") or {}
    res = report.get("result") or {}
    summary = res.get("summary") or {}
    completeness = res.get("completeness") or {}
    ref_comp = completeness.get("reference") or {}
    cand_comp = completeness.get("candidate") or {}
    diff = res.get("differential") or {}
    policies = res.get("policies") or []
    versions = res.get("versions") or {}
    metrics = res.get("snapshot_metrics") or {}
    ref_metrics = metrics.get("reference") or {}
    cand_metrics = metrics.get("candidate") or {}
    input_fps = meta.get("input_fingerprints") or {}

    overall_status = str(summary.get("overall_status", "UNKNOWN"))
    change_verdict = str(summary.get("change_verdict", "UNKNOWN"))
    cand_compliance = summary.get("candidate_compliance_status", "N/A")
    ref_compliance = summary.get("reference_compliance_status", "N/A")
    impact_stmt = summary.get("change_impact_statement") or "Sin declaración adicional de impacto."

    cand_counts = summary.get("policy_status_counts") or {"PASS": 0, "FAIL": 0, "UNKNOWN": 0}
    ref_counts = summary.get("reference_policy_status_counts") or {"PASS": 0, "FAIL": 0, "UNKNOWN": 0}

    id_to_dom = {str(p.get("id", "")): _policy_dom_id(idx) for idx, p in enumerate(policies, start=1)}

    # --- 1. Filas de tabla interactiva de políticas y tarjetas de detalle ---
    policy_rows_html: list[str] = []
    policy_details_html: list[str] = []
    transition_values: list[str] = []

    for idx, pol in enumerate(policies, start=1):
        dom_id = _policy_dom_id(idx)
        pid = str(pol.get("id", f"P{idx}"))
        desc = str(pol.get("description", ""))
        cat = str(pol.get("category", "general"))
        expected_action = str(pol.get("expected_action", ""))
        deny_enf = pol.get("deny_enforcement")
        fs = pol.get("flow_spec") or {}
        ref_eval = pol.get("reference") or {}
        cand_eval = pol.get("candidate") or {}
        transition = str(pol.get("change_classification", "UNKNOWN"))
        if transition not in transition_values:
            transition_values.append(transition)

        port_txt = f":{fs['dst_port']}" if fs.get("dst_port") is not None else ""
        flow_summary = f"{fs.get('src_ip')} -> {fs.get('dst_ip')} ({fs.get('protocol')}{port_txt})"
        expected_mode_txt = expected_action
        if deny_enf:
            expected_mode_txt = f"deny ({deny_enf.get('deny_mode', 'any_filter')})"

        cand_ret = cand_eval.get("retrieved_trace_count", cand_eval.get("trace_count", 0))
        cand_avail = cand_eval.get("available_trace_count")
        cand_avail_txt = str(cand_avail) if cand_avail is not None else "?"
        cand_cov_ok = cand_eval.get("coverage_complete")
        cov_cls = "badge-pass" if cand_cov_ok else "badge-unknown"

        cand_disps = cand_eval.get("dispositions") or []
        disp_chips = " ".join(
            f'<span class="disp-badge {_disp_cls(d)}">{_esc(d)}</span>' for d in cand_disps
        ) or '<span class="muted">—</span>'

        obs_acls = cand_eval.get("observed_deny_filters") or []
        acl_short = ""
        if obs_acls:
            acl_short = "<div class=\"small mt-xs\">" + " ".join(
                f'<span class="acl-pill acl-deny">{_esc(_fmt_acl_str(a))}</span>' for a in obs_acls
            ) + "</div>"

        search_blob = " ".join(
            [
                pid,
                desc,
                cat,
                str(fs.get("start_location", "")),
                str(fs.get("src_ip", "")),
                str(fs.get("dst_ip", "")),
                str(fs.get("protocol", "")),
                str(fs.get("dst_port", "")),
                str(ref_eval.get("status", "")),
                str(cand_eval.get("status", "")),
                transition,
                str(cand_eval.get("reason", "")),
                " ".join(_fmt_acl_str(a) for a in obs_acls),
            ]
        ).lower()

        policy_rows_html.append(
            f'<tr class="policy-row" '
            f'data-status="{_esc(str(cand_eval.get("status", "")).upper())}" '
            f'data-transition="{_esc(transition.upper())}" '
            f'data-action="{_esc(expected_action.lower())}" '
            f'data-search="{_esc(search_blob)}">'
            f'<td><div class="pol-id"><code>{_esc(pid)}</code></div>'
            f'<div class="small muted">{_esc(cat)}</div></td>'
            f'<td><div class="mono small"><strong>{_esc(fs.get("start_location"))}</strong> · {_esc(flow_summary)}</div>'
            f'<div class="small muted">{_esc(desc)}</div></td>'
            f'<td><span class="badge badge-neutral">{_esc(expected_mode_txt)}</span></td>'
            f'<td><span class="badge {_status_cls(ref_eval.get("status"))}">{_esc(ref_eval.get("status"))}</span></td>'
            f'<td><span class="badge {_status_cls(cand_eval.get("status"))}">{_esc(cand_eval.get("status"))}</span></td>'
            f'<td><span class="badge {_transition_cls(transition)}">{_esc(transition)}</span></td>'
            f'<td><span class="badge {cov_cls}">{_esc(cand_ret)}/{_esc(cand_avail_txt)}</span>'
            f'<div class="small muted">{"Completa" if cand_cov_ok else "Parcial/Inc."}</div></td>'
            f'<td><div>{disp_chips}</div>{acl_short}</td>'
            f'<td><a class="btn-link" href="#{_esc(dom_id)}" data-jump-target="{_esc(dom_id)}">Evidencia</a></td>'
            f'</tr>'
        )

        # --- Detalle técnico expandible por política ---
        open_attr = " open" if str(cand_eval.get("status", "")).upper() != "PASS" or "INDETERMINATE" in transition.upper() else ""
        ev = pol.get("evidence") or {}
        ref_flows_html = _render_structured_traces(
            ev.get("reference_flows") or [], ev.get("reference_traces") or [], "Referencia"
        )
        cand_flows_html = _render_structured_traces(
            ev.get("candidate_flows") or [], ev.get("candidate_traces") or [], "Candidato"
        )

        deny_detail_html = ""
        if deny_enf:
            exp_acl_txt = _fmt_acl_str(deny_enf.get("expected_acl")) if deny_enf.get("expected_acl") else "Cualquier filtro/ACL explícito"
            deny_detail_html = (
                f'<div><span class="kv-label">Exigencia de bloqueo</span>'
                f'<span class="kv-val"><code>{_esc(deny_enf.get("deny_mode"))}</code> · {_esc(exp_acl_txt)}</span></div>'
            )

        dst_node_html = (
            f'<div><span class="kv-label">Nodo destino exigido</span><span class="kv-val"><code>{_esc(fs.get("expected_dst_node"))}</code></span></div>'
            if fs.get("expected_dst_node")
            else ""
        )

        ref_ret = ref_eval.get("retrieved_trace_count", ref_eval.get("trace_count", 0))
        ref_avail = ref_eval.get("available_trace_count")
        ref_avail_txt = str(ref_avail) if ref_avail is not None else "?"

        policy_details_html.append(
            f'<details class="policy-card" id="{_esc(dom_id)}"{open_attr}>'
            f'<summary class="policy-card-summary">'
            f'<div class="pol-sum-left">'
            f'<code class="pol-sum-id">{_esc(pid)}</code>'
            f'<span class="pol-sum-desc">{_esc(desc)}</span>'
            f'</div>'
            f'<div class="pol-sum-badges">'
            f'<span class="badge {_status_cls(ref_eval.get("status"))}">Ref: {_esc(ref_eval.get("status"))}</span>'
            f'<span class="badge {_status_cls(cand_eval.get("status"))}">Cand: {_esc(cand_eval.get("status"))}</span>'
            f'<span class="badge {_transition_cls(transition)}">{_esc(transition)}</span>'
            f'</div>'
            f'</summary>'
            f'<div class="policy-card-body">'
            f'<div class="kv-grid mb-md">'
            f'<div><span class="kv-label">Flujo solicitado</span><span class="kv-val mono">{_esc(fs.get("start_location"))} · {_esc(flow_summary)}</span></div>'
            f'<div><span class="kv-label">Acción esperada</span><span class="kv-val"><code>{_esc(expected_action)}</code></span></div>'
            f'{deny_detail_html}'
            f'{dst_node_html}'
            f'<div><span class="kv-label">Identidad de flujo verificada</span>'
            f'<span class="kv-val">Ref=<code>{_esc(ref_eval.get("flow_identity_verified"))}</code> | Cand=<code>{_esc(cand_eval.get("flow_identity_verified"))}</code></span></div>'
            f'<div><span class="kv-label">differentialReachability</span>'
            f'<span class="kv-val"><span class="badge {_query_status_cls(ev.get("differential_reachability_status"))}">{_esc(ev.get("differential_reachability_status", "N/A"))}</span> · {_esc(ev.get("differential_reachability_count", 0))} fila(s)</span></div>'
            f'</div>'
            f'<div class="two-col mb-md">'
            f'<div class="subcard">'
            f'<div class="subcard-head"><strong>Referencia ({_esc(res.get("reference_snapshot"))})</strong>'
            f'<span class="badge {_status_cls(ref_eval.get("status"))}">{_esc(ref_eval.get("status"))}</span></div>'
            f'<p class="reason-txt">{_esc(ref_eval.get("reason"))}</p>'
            f'<div class="small muted">Cobertura ECMP: <strong>{_esc(ref_ret)}/{_esc(ref_avail_txt)}</strong> '
            f'(<code>complete={_esc(ref_eval.get("coverage_complete"))}</code>) · '
            f'Nodos finales: <code>{_esc(", ".join(ref_eval.get("observed_final_nodes") or []) or "—")}</code></div>'
            f'</div>'
            f'<div class="subcard">'
            f'<div class="subcard-head"><strong>Candidato ({_esc(res.get("candidate_snapshot"))})</strong>'
            f'<span class="badge {_status_cls(cand_eval.get("status"))}">{_esc(cand_eval.get("status"))}</span></div>'
            f'<p class="reason-txt">{_esc(cand_eval.get("reason"))}</p>'
            f'<div class="small muted">Cobertura ECMP: <strong>{_esc(cand_ret)}/{_esc(cand_avail_txt)}</strong> '
            f'(<code>complete={_esc(cand_eval.get("coverage_complete"))}</code>) · '
            f'Nodos finales: <code>{_esc(", ".join(cand_eval.get("observed_final_nodes") or []) or "—")}</code></div>'
            f'</div>'
            f'</div>'
            f'<div class="two-col">'
            f'<div>{ref_flows_html}</div>'
            f'<div>{cand_flows_html}</div>'
            f'</div>'
            f'</div>'
            f'</details>'
        )

    # --- 2. Estado de consultas diferenciales ---
    q_statuses = diff.get("query_statuses") or {}
    q_rows: list[str] = []
    for qname, qinfo in sorted(q_statuses.items()):
        qst = qinfo.get("status", "UNKNOWN") if isinstance(qinfo, dict) else str(qinfo)
        qdet = qinfo.get("details", "") if isinstance(qinfo, dict) else ""
        q_rows.append(
            f'<tr><td><code>{_esc(qname)}</code></td>'
            f'<td><span class="badge {_query_status_cls(qst)}">{_esc(qst)}</span></td>'
            f'<td>{_esc(qdet)}</td></tr>'
        )
    if not q_rows:
        q_rows.append('<tr><td colspan="3" class="muted">Sin metadatos de estado de consultas diferenciales.</td></tr>')

    # --- 3. Comparación de métricas entre snapshots ---
    metric_keys = [
        ("nodes", "Nodos"),
        ("interfaces", "Interfaces"),
        ("l3_edges", "Enlaces Capa 3"),
        ("ospf_sessions", "Sesiones OSPF"),
        ("routes", "Rutas (RIB)"),
    ]
    metric_rows: list[str] = []
    for key, label in metric_keys:
        rv = ref_metrics.get(key)
        cv = cand_metrics.get(key)
        if isinstance(rv, int) and isinstance(cv, int):
            delta = cv - rv
            delta_str = f"+{delta}" if delta > 0 else str(delta)
            dcls = "delta-change" if delta != 0 else "muted"
        else:
            delta_str = "—"
            dcls = "muted"
        metric_rows.append(
            f'<tr><td>{_esc(label)}</td><td class="mono">{_esc(rv)}</td>'
            f'<td class="mono">{_esc(cv)}</td><td class="mono {dcls}">{_esc(delta_str)}</td></tr>'
        )

    # --- 4. Cambios de filtros en interfaces, compareFilters y rutas ---
    iface_diff = diff.get("interface_properties_differential") or {}
    filter_attach = iface_diff.get("filter_attachment_changes") or []
    func_iface = iface_diff.get("functional_interface_changes") or []
    desc_iface = iface_diff.get("description_changed_interfaces") or []

    fa_rows = [
        f'<tr><td class="mono">{_esc(fc.get("interface"))}</td>'
        f'<td><code>{_esc(fc.get("direction"))}</code></td>'
        f'<td class="mono">{_esc(fc.get("reference_filter"))}</td>'
        f'<td class="mono"><strong>{_esc(fc.get("candidate_filter"))}</strong></td></tr>'
        for fc in filter_attach
    ]
    if not fa_rows:
        fa_rows = ['<tr><td colspan="4" class="muted">Sin cambios de asignación ACL en interfaces (Incoming/Outgoing_Filter_Name).</td></tr>']

    fi_rows = [
        f'<tr><td class="mono">{_esc(fic.get("interface"))}</td>'
        f'<td><code>{_esc(fic.get("property"))}</code></td>'
        f'<td class="mono">{_esc(fic.get("reference_value"))}</td>'
        f'<td class="mono"><strong>{_esc(fic.get("candidate_value"))}</strong></td></tr>'
        for fic in func_iface
    ]

    cf_obj = diff.get("compare_filters") or {}
    cf_rows_data = cf_obj.get("rows") or []
    cf_rows = [
        f'<tr><td class="mono">{_esc(r.get("Node"))}</td>'
        f'<td class="mono">{_esc(r.get("Filter_Name"))}</td>'
        f'<td class="mono small">{_esc(r.get("Reference_Line_Content"))}</td>'
        f'<td class="mono small">{_esc(r.get("Line_Content"))}</td>'
        f'<td><span class="badge badge-neutral">{_esc(r.get("Line_Action"))}</span></td></tr>'
        for r in cf_rows_data
    ]
    if not cf_rows:
        cf_rows = ['<tr><td colspan="5" class="muted">Sin diferencias reportadas por compareFilters en el alcance consultado.</td></tr>']

    routes_obj = diff.get("routes_differential") or {}
    routes_rows_data = routes_obj.get("rows") or []
    routes_rows_html: list[str] = []
    for r in routes_rows_data:
        routes_rows_html.append(
            f'<tr>'
            f'<td class="mono">{_esc(r.get("Node"))}</td>'
            f'<td class="mono">{_esc(r.get("VRF"))}</td>'
            f'<td class="mono">{_esc(r.get("Network"))}</td>'
            f'<td><span class="badge badge-neutral">{_esc(r.get("Entry_Presence"))}</span></td>'
            f'<td class="mono small">{_esc(r.get("Reference_Protocol"))} / {_esc(r.get("Reference_Next_Hop"))}</td>'
            f'<td class="mono small">{_esc(r.get("Snapshot_Protocol"))} / {_esc(r.get("Snapshot_Next_Hop"))}</td>'
            f'</tr>'
        )
    if not routes_rows_html:
        routes_rows_html = ['<tr><td colspan="6" class="muted">Sin diferencias en tablas de encaminamiento (RIB).</td></tr>']

    # --- 5. Opciones dinámicas de filtro de transición ---
    transition_options = "".join(
        f'<option value="{_esc(tv.upper())}">{_esc(tv)}</option>' for tv in transition_values
    )

    # --- 6. Payload determinista para visor JSON seguro ---
    deterministic_view = {
        "metadata": {
            "engine": meta.get("engine", "nac_validator"),
            "engine_version": meta.get("engine_version"),
            "batfish_host": meta.get("batfish_host"),
            "input_fingerprints": input_fps if input_fps else None,
            "deterministic_sha256": meta.get("deterministic_sha256"),
        },
        "result": res,
    }
    safe_json_blob = _safe_json_for_script(deterministic_view)

    bf_comp = versions.get("batfish_components") or {}
    bf_ver_txt = ", ".join(f"{k}={v}" for k, v in sorted(bf_comp.items())) if isinstance(bf_comp, dict) and bf_comp else "—"

    ref_fp_sha = input_fps.get("reference_snapshot_sha256")
    cand_fp_sha = input_fps.get("candidate_snapshot_sha256")
    ref_an_sha = input_fps.get("reference_analyzed_files_sha256")
    cand_an_sha = input_fps.get("candidate_analyzed_files_sha256")
    ref_an_cnt = input_fps.get("reference_analyzed_file_count")
    cand_an_cnt = input_fps.get("candidate_analyzed_file_count")
    pol_fp_sha = input_fps.get("policy_config_sha256")
    ref_fp_cnt = input_fps.get("reference_file_count")
    cand_fp_cnt = input_fps.get("candidate_file_count")

    diff_sources = summary.get("functional_diff_sources") or []
    diff_sources_html = (
        " ".join(f'<span class="badge badge-neutral">{_esc(src)}</span>' for src in diff_sources)
        if diff_sources
        else '<span class="muted">Ninguna fuente funcional observada en alcance</span>'
    )

    banner_cls = {
        "PASS": "banner-pass",
        "FAIL": "banner-fail",
        "UNKNOWN": "banner-unknown",
    }.get(overall_status.upper(), "banner-unknown")

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';">
<title>Network AI Copilot — {_esc(res.get('policy_set_name', 'Informe'))} [{_esc(overall_status)}]</title>
<style>
  :root {{
    --bg: #f3f6fa;
    --surface: #ffffff;
    --surface-alt: #f8fafc;
    --border: #d8e1ec;
    --text: #0f172a;
    --muted: #526071;
    --navy: #0f1e36;
    --navy-light: #1e3354;
    --pass-bg: #e7f6ee;
    --pass-fg: #11643b;
    --pass-bd: #9fd8ba;
    --fail-bg: #fdecec;
    --fail-fg: #a61b1b;
    --fail-bd: #f3b1b1;
    --unk-bg: #fef4e2;
    --unk-fg: #9a5504;
    --unk-bd: #f5ce88;
    --rem-bg: #eaefff;
    --rem-fg: #2643a8;
    --rem-bd: #b5c6fa;
    --warn-bg: #fff0e6;
    --warn-fg: #9a3412;
    --warn-bd: #f5be9d;
    --radius: 10px;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
    --sans: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, Helvetica, Arial, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
    font-size: 14px;
  }}
  code, pre, .mono {{ font-family: var(--mono); }}
  a {{ color: #1d4ed8; text-decoration: none; }}
  a:hover {{ text-decoration: underline; }}

  /* Topbar */
  .topbar {{
    background: var(--navy);
    color: #f8fafc;
    padding: 14px 24px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    position: sticky;
    top: 0;
    z-index: 20;
    box-shadow: 0 2px 10px rgba(15, 23, 42, 0.18);
  }}
  .brand {{ display: flex; align-items: center; gap: 10px; }}
  .brand-mark {{
    width: 30px; height: 30px; border-radius: 7px;
    background: linear-gradient(135deg, #2563eb, #0ea5e9);
    display: inline-flex; align-items: center; justify-content: center;
    font-weight: 800; font-size: 13px; color: #fff; letter-spacing: 0.5px;
  }}
  .brand-title {{ font-weight: 700; font-size: 15px; }}
  .brand-sub {{ font-size: 12px; color: #94a3b8; }}
  .nav-links {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .nav-links a {{
    color: #dbe7f5;
    font-size: 12px;
    padding: 5px 10px;
    border-radius: 6px;
    background: rgba(255, 255, 255, 0.07);
  }}
  .nav-links a:hover {{ background: rgba(255, 255, 255, 0.16); text-decoration: none; }}

  /* Layout */
  .container {{ max-width: 1360px; margin: 0 auto; padding: 22px 24px 48px; }}
  .section {{ margin-top: 24px; scroll-margin-top: 72px; }}
  .section-title {{
    font-size: 17px; font-weight: 700; margin: 0 0 12px;
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    color: var(--navy);
  }}

  /* Verdict Banner */
  .verdict-banner {{
    border-radius: 12px;
    padding: 20px 24px;
    border: 1.5px solid var(--border);
    background: var(--surface);
    display: grid;
    grid-template-columns: auto 1fr auto;
    gap: 18px;
    align-items: center;
    box-shadow: 0 2px 6px rgba(15, 23, 42, 0.04);
  }}
  .banner-pass {{ border-left: 7px solid var(--pass-fg); background: linear-gradient(90deg, var(--pass-bg) 0%, #fff 28%); }}
  .banner-fail {{ border-left: 7px solid var(--fail-fg); background: linear-gradient(90deg, var(--fail-bg) 0%, #fff 28%); }}
  .banner-unknown {{ border-left: 7px solid var(--unk-fg); background: linear-gradient(90deg, var(--unk-bg) 0%, #fff 28%); }}
  .verdict-pill-lg {{
    font-size: 22px; font-weight: 800; letter-spacing: 0.6px;
    padding: 10px 18px; border-radius: 10px; text-align: center; min-width: 130px;
  }}
  .verdict-main h1 {{ margin: 0 0 4px; font-size: 20px; color: var(--navy); }}
  .verdict-code {{ font-family: var(--mono); font-size: 13px; font-weight: 700; color: var(--navy-light); }}
  .verdict-impact {{ margin: 6px 0 0; color: #1e293b; font-size: 14px; }}
  .verdict-snapshots {{
    text-align: right; font-size: 12px; color: var(--muted);
    background: var(--surface-alt); border: 1px solid var(--border);
    border-radius: 8px; padding: 10px 14px;
  }}

  /* Cards & Grids */
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-top: 16px; }}
  .two-col {{ display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px 18px;
    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.03);
  }}
  .card-head {{
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    margin-bottom: 10px; padding-bottom: 8px; border-bottom: 1px solid #edf2f7;
  }}
  .card-head h3 {{ margin: 0; font-size: 14px; color: var(--navy); }}
  .subcard {{
    background: var(--surface-alt);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }}
  .subcard-head {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }}
  .kpi-title {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; color: var(--muted); font-weight: 700; }}
  .kpi-big {{ font-size: 20px; font-weight: 800; margin: 6px 0; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .count-strip {{ display: flex; gap: 6px; flex-wrap: wrap; margin-top: 6px; }}
  .kv-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; }}
  .kv-label {{ display: block; font-size: 11px; text-transform: uppercase; color: var(--muted); font-weight: 600; }}
  .kv-val {{ font-size: 13px; color: var(--text); word-break: break-word; }}

  /* Badges */
  .badge {{
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 700; border: 1px solid transparent; white-space: nowrap;
  }}
  .badge-pass {{ background: var(--pass-bg); color: var(--pass-fg); border-color: var(--pass-bd); }}
  .badge-fail {{ background: var(--fail-bg); color: var(--fail-fg); border-color: var(--fail-bd); }}
  .badge-unknown {{ background: var(--unk-bg); color: var(--unk-fg); border-color: var(--unk-bd); }}
  .badge-remediated {{ background: var(--rem-bg); color: var(--rem-fg); border-color: var(--rem-bd); }}
  .badge-warn-dark {{ background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }}
  .badge-neutral {{ background: #eef2f6; color: #334155; border-color: #cbd5e1; }}

  .policy-chip {{
    display: inline-block; padding: 2px 7px; border-radius: 6px;
    font-family: var(--mono); font-size: 11px; font-weight: 700; border: 1px solid transparent;
    margin: 2px 2px 2px 0;
  }}
  .transition-row {{ display: flex; justify-content: space-between; align-items: baseline; gap: 8px; padding: 4px 0; border-bottom: 1px dashed #edf2f7; font-size: 12px; }}
  .transition-row:last-child {{ border-bottom: none; }}

  /* Filters & Table */
  .filter-bar {{
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 12px 14px; margin-bottom: 12px;
  }}
  .filter-bar input[type="search"], .filter-bar select {{
    padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 7px;
    font-size: 13px; background: #fff; color: var(--text);
  }}
  .filter-bar input[type="search"] {{ min-width: 240px; flex: 1 1 220px; }}
  .pill-group {{ display: flex; gap: 4px; flex-wrap: wrap; }}
  .filter-pill, .btn {{
    padding: 6px 11px; border-radius: 7px; border: 1px solid #cbd5e1;
    background: #fff; color: #334155; font-size: 12px; font-weight: 600; cursor: pointer;
  }}
  .filter-pill.active {{ background: var(--navy); color: #fff; border-color: var(--navy); }}
  .btn:hover, .filter-pill:hover {{ background: #eef2f6; }}
  .filter-pill.active:hover {{ background: var(--navy-light); }}
  .filter-count {{ margin-left: auto; font-size: 12px; color: var(--muted); font-weight: 600; }}

  .table-wrap {{ overflow-x: auto; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{
    background: var(--surface-alt); text-align: left; padding: 10px 12px;
    font-size: 11px; text-transform: uppercase; letter-spacing: 0.4px;
    color: var(--muted); border-bottom: 1px solid var(--border); white-space: nowrap;
  }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #edf2f7; vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  tr.hidden-row {{ display: none; }}
  .btn-link {{
    display: inline-block; padding: 4px 9px; border-radius: 6px;
    background: #eef4ff; color: #1e40af; font-size: 12px; font-weight: 600; border: 1px solid #c7d9fe;
  }}
  .btn-link:hover {{ background: #dbe8ff; text-decoration: none; }}

  /* Policy Detail Cards & Traces */
  .policy-card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius); margin-bottom: 12px; overflow: hidden;
  }}
  .policy-card-summary {{
    padding: 13px 16px; cursor: pointer; list-style: none;
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    background: var(--surface-alt); border-bottom: 1px solid transparent;
  }}
  .policy-card[open] .policy-card-summary {{ border-bottom-color: var(--border); }}
  .pol-sum-left {{ display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }}
  .pol-sum-id {{ font-weight: 800; font-size: 14px; color: var(--navy); }}
  .pol-sum-desc {{ color: #334155; font-size: 13px; }}
  .pol-sum-badges {{ display: flex; gap: 6px; flex-wrap: wrap; }}
  .policy-card-body {{ padding: 16px; }}
  .reason-txt {{ margin: 6px 0 8px; font-size: 13px; color: #1e293b; }}

  .flow-box {{
    border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
    background: #fff; margin-bottom: 10px;
  }}
  .flow-box-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; font-size: 12px; }}
  .meta-line {{ font-size: 12px; color: var(--muted); margin-bottom: 8px; }}
  .trace-item {{
    border-top: 1px dashed #e2e8f0; padding: 8px 0;
  }}
  .trace-head {{ display: flex; align-items: center; flex-wrap: wrap; gap: 6px; }}
  .trace-num {{ font-size: 11px; font-weight: 700; color: var(--muted); }}
  .disp-badge {{
    display: inline-block; padding: 2px 7px; border-radius: 5px;
    font-family: var(--mono); font-size: 11px; font-weight: 700;
  }}
  .disp-accepted {{ background: var(--pass-bg); color: var(--pass-fg); }}
  .disp-denied {{ background: var(--fail-bg); color: var(--fail-fg); }}
  .disp-noroute {{ background: var(--unk-bg); color: var(--unk-fg); }}
  .disp-other {{ background: #e2e8f0; color: #334155; }}
  .hop-chain {{ display: flex; align-items: center; flex-wrap: wrap; gap: 4px; }}
  .hop-pill {{
    background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 5px;
    padding: 1px 6px; font-family: var(--mono); font-size: 11px; color: #0f172a;
  }}
  .hop-arrow {{ color: #64748b; font-weight: 700; }}
  .trace-meta-pills {{ margin-top: 6px; display: flex; flex-wrap: wrap; gap: 6px; }}
  .acl-pill {{
    display: inline-block; padding: 2px 7px; border-radius: 5px;
    font-family: var(--mono); font-size: 11px; border: 1px solid transparent;
  }}
  .acl-deny {{ background: var(--fail-bg); color: var(--fail-fg); border-color: var(--fail-bd); font-weight: 700; }}
  .acl-permit {{ background: #eef6ff; color: #1d4ed8; border-color: #bfdbfe; }}
  .acl-final {{ background: #f1f5f9; color: #334155; border-color: #cbd5e1; }}
  .raw-trace {{ margin-top: 6px; font-size: 12px; }}
  .raw-trace summary {{ cursor: pointer; color: #1d4ed8; font-weight: 600; }}
  .raw-trace pre {{
    margin: 6px 0 0; padding: 10px; background: #0f172a; color: #e2e8f0;
    border-radius: 6px; overflow-x: auto; font-size: 11px; line-height: 1.45;
  }}

  /* Utilities & Notices */
  .muted {{ color: var(--muted); }}
  .small {{ font-size: 12px; }}
  .mt-xs {{ margin-top: 4px; }}
  .mt-sm {{ margin-top: 8px; }}
  .mb-md {{ margin-bottom: 12px; }}
  .delta-change {{ color: #b45309; font-weight: 700; }}
  .empty-box {{ padding: 12px; border: 1px dashed var(--border); border-radius: 8px; color: var(--muted); font-size: 12px; }}
  .issue-list {{ margin: 6px 0 0; padding-left: 18px; font-size: 12px; }}
  .issue-list li {{ margin-bottom: 4px; }}
  .notice-box {{
    background: #fffbeb; border: 1px solid #f6d38b; border-left: 5px solid #b45309;
    border-radius: var(--radius); padding: 16px 18px;
  }}
  .notice-box h3 {{ margin: 0 0 8px; font-size: 15px; color: #78350f; }}
  .notice-box ul {{ margin: 0; padding-left: 20px; font-size: 13px; color: #451a03; }}
  .notice-box li {{ margin-bottom: 4px; }}
  .json-viewer {{
    max-height: 460px; overflow: auto; background: #0f172a; color: #e2e8f0;
    padding: 14px; border-radius: 8px; font-size: 11px; line-height: 1.45; margin-top: 10px;
  }}
  .hash-code {{ font-family: var(--mono); font-size: 11.5px; word-break: break-all; background: #f1f5f9; padding: 2px 6px; border-radius: 4px; }}

  @media (max-width: 1024px) {{
    .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .verdict-banner {{ grid-template-columns: 1fr; }}
    .verdict-snapshots {{ text-align: left; }}
  }}
  @media (max-width: 720px) {{
    .kpi-grid, .two-col {{ grid-template-columns: 1fr; }}
  }}
</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <span class="brand-mark">NAC</span>
      <div>
        <div class="brand-title">Network AI Copilot · Informe de Validación de Cambio</div>
        <div class="brand-sub">Motor determinista offline (Batfish + Pybatfish) · Vista local de solo lectura</div>
      </div>
    </div>
    <nav class="nav-links" aria-label="Navegación del informe">
      <a href="#resumen">Resumen</a>
      <a href="#politicas">Políticas ({len(policies)})</a>
      <a href="#evidencias">Trazas y ACL</a>
      <a href="#diferencial">Diferencial</a>
      <a href="#completitud">Completitud</a>
      <a href="#huellas">Versiones y Huellas</a>
      <a href="#metodologia">Metodología</a>
    </nav>
  </header>

  <main class="container">
    <!-- 1. VEREDICTO GLOBAL -->
    <section id="resumen" class="section">
      <div class="verdict-banner {banner_cls}">
        <div class="verdict-pill-lg {_status_cls(overall_status)}" data-testid="overall-status">{_esc(overall_status)}</div>
        <div class="verdict-main">
          <h1>{_esc(res.get('policy_set_name', 'Sin nombre'))}</h1>
          <div class="verdict-code" data-testid="change-verdict">{_esc(change_verdict)}</div>
          <p class="verdict-impact" data-testid="impact-statement">{_esc(impact_stmt)}</p>
          <div class="small muted mt-xs">{_esc(res.get('policy_set_description', ''))}</div>
        </div>
        <div class="verdict-snapshots">
          <div><strong>Referencia:</strong> <code>{_esc(res.get('reference_snapshot'))}</code></div>
          <div><strong>Candidato:</strong> <code>{_esc(res.get('candidate_snapshot'))}</code></div>
          <div><strong>Límite trazas (<code>max_traces</code>):</strong> <code>{_esc(res.get('max_traces', '—'))}</code></div>
        </div>
      </div>

      <!-- KPI CARDS -->
      <div class="kpi-grid">
        <div class="card">
          <div class="kpi-title">Cumplimiento Absoluto · Referencia</div>
          <div class="kpi-big">
            <span class="badge {_status_cls(ref_compliance)}" data-testid="ref-compliance">{_esc(ref_compliance)}</span>
            <span class="badge {'badge-pass' if ref_comp.get('complete') else 'badge-unknown'}">{'Completa' if ref_comp.get('complete') else 'Incompleta'}</span>
          </div>
          <div class="count-strip">
            <span class="badge badge-pass">PASS: {_esc(ref_counts.get('PASS', 0))}</span>
            <span class="badge badge-fail">FAIL: {_esc(ref_counts.get('FAIL', 0))}</span>
            <span class="badge badge-unknown">UNKNOWN: {_esc(ref_counts.get('UNKNOWN', 0))}</span>
          </div>
        </div>

        <div class="card">
          <div class="kpi-title">Cumplimiento Absoluto · Candidato</div>
          <div class="kpi-big">
            <span class="badge {_status_cls(cand_compliance)}" data-testid="cand-compliance">{_esc(cand_compliance)}</span>
            <span class="badge {'badge-pass' if cand_comp.get('complete') else 'badge-unknown'}">{'Completo' if cand_comp.get('complete') else 'Incompleto'}</span>
          </div>
          <div class="count-strip">
            <span class="badge badge-pass">PASS: {_esc(cand_counts.get('PASS', 0))}</span>
            <span class="badge badge-fail">FAIL: {_esc(cand_counts.get('FAIL', 0))}</span>
            <span class="badge badge-unknown">UNKNOWN: {_esc(cand_counts.get('UNKNOWN', 0))}</span>
          </div>
        </div>

        <div class="card">
          <div class="kpi-title">Transiciones e Incertidumbres (Simultáneas)</div>
          <div class="transition-row">
            <span>Regresiones nuevas</span>
            <span>{_render_policy_jump_chips(summary.get('new_regressions') or [], id_to_dom, 'badge-fail')}</span>
          </div>
          <div class="transition-row">
            <span>Correcciones (Remediated)</span>
            <span>{_render_policy_jump_chips(summary.get('remediated_policies') or [], id_to_dom, 'badge-remediated')}</span>
          </div>
          <div class="transition-row">
            <span>Preexistentes</span>
            <span>{_render_policy_jump_chips(summary.get('preexisting_violations') or [], id_to_dom, 'badge-warn-dark')}</span>
          </div>
          <div class="transition-row">
            <span>Indeterminadas (Ref/Cand)</span>
            <span>{_render_policy_jump_chips(summary.get('indeterminate_comparisons') or [], id_to_dom, 'badge-unknown')}</span>
          </div>
        </div>

        <div class="card">
          <div class="kpi-title">Impacto Diferencial en Alcance</div>
          <div class="kpi-big">
            <span class="badge {'badge-warn-dark' if summary.get('has_functional_diff') else 'badge-pass'}">
              Diff funcional: {'SÍ' if summary.get('has_functional_diff') else 'NO'}
            </span>
          </div>
          <div class="small muted">
            Consultas nativas: <code>{_esc(summary.get('native_differential_diff_detected'))}</code> ·
            Impacto políticas: <code>{_esc(summary.get('policy_impact_detected'))}</code>
          </div>
          <div class="mt-xs">{diff_sources_html}</div>
        </div>
      </div>
    </section>

    <!-- 2. TABLA INTERACTIVA DE POLÍTICAS -->
    <section id="politicas" class="section">
      <div class="section-title">
        <span>2. Tabla de Políticas ({len(policies)})</span>
      </div>
      <div class="filter-bar" role="region" aria-label="Filtros de políticas">
        <input type="search" id="policy-search" placeholder="Buscar por ID, IP, puerto, ACL, motivo..." aria-label="Buscar políticas">
        <div class="pill-group" role="group" aria-label="Filtrar por estado candidato">
          <button type="button" class="filter-pill active" data-filter-status="ALL">Todos</button>
          <button type="button" class="filter-pill" data-filter-status="PASS">PASS</button>
          <button type="button" class="filter-pill" data-filter-status="FAIL">FAIL</button>
          <button type="button" class="filter-pill" data-filter-status="UNKNOWN">UNKNOWN</button>
        </div>
        <select id="filter-transition" aria-label="Filtrar por transición">
          <option value="ALL">Todas las transiciones</option>
          {transition_options}
        </select>
        <select id="filter-action" aria-label="Filtrar por acción esperada">
          <option value="ALL">Acción: Todas</option>
          <option value="allow">allow</option>
          <option value="deny">deny</option>
        </select>
        <button type="button" class="btn" id="btn-reset-filters">Limpiar</button>
        <span class="filter-count" id="policy-filter-count">Mostrando {len(policies)} de {len(policies)} políticas</span>
      </div>

      <div class="table-wrap">
        <table id="policies-table">
          <thead>
            <tr>
              <th>Política</th>
              <th>Flujo y descripción</th>
              <th>Esperado</th>
              <th>Ref</th>
              <th>Cand</th>
              <th>Transición</th>
              <th>Cobertura ECMP</th>
              <th>Disposiciones y ACL</th>
              <th>Detalle</th>
            </tr>
          </thead>
          <tbody>
            {"".join(policy_rows_html) if policy_rows_html else '<tr><td colspan="9" class="muted">Sin políticas en el informe.</td></tr>'}
          </tbody>
        </table>
      </div>
    </section>

    <!-- 3. DETALLE DE RUTAS ECMP Y BLOQUEOS ACL -->
    <section id="evidencias" class="section">
      <div class="section-title">
        <span>3. Detalle de Rutas ECMP, Cobertura y Puntos de Bloqueo ACL</span>
        <div>
          <button type="button" class="btn" id="btn-expand-all">Expandir todas</button>
          <button type="button" class="btn" id="btn-collapse-all">Contraer todas</button>
        </div>
      </div>
      {"".join(policy_details_html) if policy_details_html else '<div class="empty-box">Sin políticas evaluadas.</div>'}
    </section>

    <!-- 4. COMPARACIÓN ENTRE SNAPSHOTS Y CONSULTAS DIFERENCIALES -->
    <section id="diferencial" class="section">
      <div class="section-title"><span>4. Comparación entre Snapshots y Consultas Diferenciales</span></div>

      <div class="two-col mb-md">
        <div class="card">
          <div class="card-head">
            <h3>Estado y Alcance de Consultas Diferenciales</h3>
            <span class="badge badge-neutral">Alcance compareFilters: {_esc(cf_obj.get('scope', 'N/A'))}</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Consulta</th><th>Estado</th><th>Alcance y detalle</th></tr></thead>
              <tbody>{"".join(q_rows)}</tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-head"><h3>Métricas Comparativas de Snapshots</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Métrica</th><th>Referencia</th><th>Candidato</th><th>Delta</th></tr></thead>
              <tbody>{"".join(metric_rows)}</tbody>
            </table>
          </div>
          <div class="small muted mt-sm">
            Cambios cosméticos de <code>Description</code> en interfaces:
            <code>{_esc(', '.join(desc_iface) if desc_iface else 'Ninguno')}</code>
          </div>
        </div>
      </div>

      <div class="card mb-md">
        <div class="card-head">
          <h3>Cambios de Filtros ACL Asignados a Interfaces (<code>Incoming</code> / <code>Outgoing_Filter_Name</code>)</h3>
          <span class="badge badge-neutral">{len(filter_attach)} cambio(s)</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Interfaz</th><th>Dirección</th><th>Filtro Referencia</th><th>Filtro Candidato</th></tr></thead>
            <tbody>{"".join(fa_rows)}</tbody>
          </table>
        </div>
        {(
            '<h4 class="mt-sm mb-md">Otros cambios funcionales de interfaz</h4>'
            '<div class="table-wrap"><table><thead><tr><th>Interfaz</th><th>Propiedad</th><th>Referencia</th><th>Candidato</th></tr></thead>'
            '<tbody>' + "".join(fi_rows) + '</tbody></table></div>'
        ) if fi_rows else ''}
      </div>

      <div class="card mb-md">
        <div class="card-head">
          <h3>Diferencias de Reglas ACL (<code>compareFilters</code>)</h3>
          <span class="badge {_query_status_cls(cf_obj.get('status'))}">{_esc(cf_obj.get('status', 'N/A'))} · {_esc(cf_obj.get('row_count', len(cf_rows_data)))} fila(s)</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Nodo</th><th>Filtro</th><th>Línea Referencia</th><th>Línea Candidato</th><th>Acción</th></tr></thead>
            <tbody>{"".join(cf_rows)}</tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h3>Diferencias en Tablas de Encaminamiento (<code>routes</code> diferencial)</h3>
          <span class="badge {_query_status_cls(routes_obj.get('status'))}">{_esc(routes_obj.get('status', 'N/A'))} · {_esc(routes_obj.get('row_count', len(routes_rows_data)))} fila(s)</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Nodo</th><th>VRF</th><th>Red</th><th>Presencia</th><th>Ref (Proto / NH)</th><th>Cand (Proto / NH)</th></tr></thead>
            <tbody>{"".join(routes_rows_html)}</tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- 5. COMPLETITUD Y CALIDAD DE PARSING -->
    <section id="completitud" class="section">
      <div class="section-title"><span>5. Completitud y Calidad de Parsing (Ambos Snapshots)</span></div>
      <div class="two-col">
        {_render_completeness_card('Referencia', ref_comp)}
        {_render_completeness_card('Candidato', cand_comp)}
      </div>
    </section>

    <!-- 6. VERSIONES, HUELLAS DE ENTRADAS Y RESULTADOS -->
    <section id="huellas" class="section">
      <div class="section-title"><span>6. Versiones, Huellas de Entradas y Reproducibilidad</span></div>
      <div class="card">
        <div class="kv-grid mb-md">
          <div><span class="kv-label">Motor</span><span class="kv-val"><code>{_esc(meta.get('engine', 'nac_validator'))}</code> v<code>{_esc(meta.get('engine_version', '—'))}</code></span></div>
          <div><span class="kv-label">Host Batfish local</span><span class="kv-val"><code>{_esc(meta.get('batfish_host', '—'))}</code></span></div>
          <div><span class="kv-label">Python / Pybatfish / Pandas</span><span class="kv-val"><code>{_esc(versions.get('python'))}</code> / <code>{_esc(versions.get('pybatfish'))}</code> / <code>{_esc(versions.get('pandas'))}</code></span></div>
          <div><span class="kv-label">Batfish (componentes)</span><span class="kv-val"><code>{_esc(bf_ver_txt)}</code></span></div>
        </div>
        <div class="kv-grid mb-md">
          <div>
            <span class="kv-label">Huella SHA-256 · Snapshot Referencia ({_esc(ref_fp_cnt if ref_fp_cnt is not None else '—')} archivos)</span>
            <div class="hash-code" data-testid="ref-fp">{_esc(ref_fp_sha or 'No presente en este JSON')}</div>
            {(f'<div class="small muted mt-xs">Analizados por Batfish ({_esc(ref_an_cnt)}): <code class="hash-code">{_esc(ref_an_sha)}</code></div>') if ref_an_sha else ''}
          </div>
          <div>
            <span class="kv-label">Huella SHA-256 · Snapshot Candidato ({_esc(cand_fp_cnt if cand_fp_cnt is not None else '—')} archivos)</span>
            <div class="hash-code" data-testid="cand-fp">{_esc(cand_fp_sha or 'No presente en este JSON')}</div>
            {(f'<div class="small muted mt-xs">Analizados por Batfish ({_esc(cand_an_cnt)}): <code class="hash-code">{_esc(cand_an_sha)}</code></div>') if cand_an_sha else ''}
          </div>
          <div>
            <span class="kv-label">Huella SHA-256 · Política normalizada</span>
            <div class="hash-code" data-testid="policy-fp">{_esc(pol_fp_sha or 'No presente en este JSON')}</div>
          </div>
          <div>
            <span class="kv-label">Huella SHA-256 determinista · Resultado</span>
            <div class="hash-code" id="result-sha256" data-testid="result-sha256">{_esc(meta.get('deterministic_sha256'))}</div>
          </div>
        </div>
        <details id="json-details">
          <summary class="btn" style="display:inline-block;">Mostrar / ocultar JSON determinista del motor</summary>
          <pre id="json-preview" class="json-viewer"></pre>
        </details>
      </div>
    </section>

    <!-- 7. LIMITACIONES METODOLÓGICAS -->
    <section id="metodologia" class="section">
      <div class="notice-box">
        <h3>Limitaciones Metodológicas y Alcance del Análisis</h3>
        <ul>
          <li><strong>Modelado offline estático (Batfish) &ne; plano físico ni producción en tiempo real:</strong> este informe analiza configuraciones de red de forma estática; no observa enlaces físicos, tablas ARP/MAC dinámicas, saturación de CPU/TCAM, firewalls locales de servidores no modelados ni estado de servicios de aplicación.</li>
          <li><strong>Alcance acotado de la conclusión:</strong> un veredicto <code>PASS_NO_OBSERVED_DIFF_IN_SCOPE</code> significa que no se observaron diferencias funcionales <em>dentro del inventario, políticas y consultas ejecutadas</em>; no constituye prueba universal fuera de dicho alcance.</li>
          <li><strong>Cobertura del MVP actual:</strong> validado sobre configuraciones sintéticas Cisco IOS (OSPF Área 0, ACLs extendidas <code>in</code>/<code>out</code>) y protocolos <code>TCP</code> e <code>ICMP</code>.</li>
          <li><strong>Integridad de la interfaz:</strong> esta vista HTML es estrictamente de solo lectura y se genera directamente a partir del JSON emitido por <code>nac_validator</code>, sin recalcular ni modificar veredictos.</li>
        </ul>
      </div>
    </section>
  </main>

  <script id="nac-report-json" type="application/json">{safe_json_blob}</script>
  <script>
    (function () {{
      "use strict";
      var searchInput = document.getElementById("policy-search");
      var transSelect = document.getElementById("filter-transition");
      var actionSelect = document.getElementById("filter-action");
      var resetBtn = document.getElementById("btn-reset-filters");
      var countEl = document.getElementById("policy-filter-count");
      var statusBtns = Array.prototype.slice.call(document.querySelectorAll(".filter-pill[data-filter-status]"));
      var rows = Array.prototype.slice.call(document.querySelectorAll("#policies-table tbody tr.policy-row"));
      var activeStatus = "ALL";

      function applyFilters() {{
        var q = (searchInput && searchInput.value ? searchInput.value : "").trim().toLowerCase();
        var trVal = transSelect ? transSelect.value : "ALL";
        var actVal = actionSelect ? actionSelect.value : "ALL";
        var visible = 0;

        rows.forEach(function (row) {{
          var st = row.getAttribute("data-status") || "";
          var tr = row.getAttribute("data-transition") || "";
          var act = row.getAttribute("data-action") || "";
          var blob = row.getAttribute("data-search") || "";
          var matchStatus = activeStatus === "ALL" || st === activeStatus;
          var matchTrans = trVal === "ALL" || tr === trVal;
          var matchAct = actVal === "ALL" || act === actVal;
          var matchSearch = !q || blob.indexOf(q) !== -1;

          if (matchStatus && matchTrans && matchAct && matchSearch) {{
            row.classList.remove("hidden-row");
            visible += 1;
          }} else {{
            row.classList.add("hidden-row");
          }}
        }});

        if (countEl) {{
          countEl.textContent = "Mostrando " + visible + " de " + rows.length + " políticas";
        }}
      }}

      statusBtns.forEach(function (btn) {{
        btn.addEventListener("click", function () {{
          activeStatus = btn.getAttribute("data-filter-status") || "ALL";
          statusBtns.forEach(function (b) {{ b.classList.remove("active"); }});
          btn.classList.add("active");
          applyFilters();
        }});
      }});

      if (searchInput) {{ searchInput.addEventListener("input", applyFilters); }}
      if (transSelect) {{ transSelect.addEventListener("change", applyFilters); }}
      if (actionSelect) {{ actionSelect.addEventListener("change", applyFilters); }}
      if (resetBtn) {{
        resetBtn.addEventListener("click", function () {{
          activeStatus = "ALL";
          statusBtns.forEach(function (b) {{
            b.classList.toggle("active", b.getAttribute("data-filter-status") === "ALL");
          }});
          if (searchInput) {{ searchInput.value = ""; }}
          if (transSelect) {{ transSelect.value = "ALL"; }}
          if (actionSelect) {{ actionSelect.value = "ALL"; }}
          applyFilters();
        }});
      }}

      var expandAll = document.getElementById("btn-expand-all");
      var collapseAll = document.getElementById("btn-collapse-all");
      var policyCards = Array.prototype.slice.call(document.querySelectorAll("details.policy-card"));
      if (expandAll) {{
        expandAll.addEventListener("click", function () {{
          policyCards.forEach(function (d) {{ d.open = true; }});
        }});
      }}
      if (collapseAll) {{
        collapseAll.addEventListener("click", function () {{
          policyCards.forEach(function (d) {{ d.open = false; }});
        }});
      }}

      Array.prototype.slice.call(document.querySelectorAll("[data-jump-target]")).forEach(function (link) {{
        link.addEventListener("click", function () {{
          var tid = link.getAttribute("data-jump-target");
          var target = tid ? document.getElementById(tid) : null;
          if (target && target.tagName === "DETAILS") {{
            target.open = true;
          }}
        }});
      }});

      var jsonScript = document.getElementById("nac-report-json");
      var jsonPreview = document.getElementById("json-preview");
      if (jsonScript && jsonPreview) {{
        try {{
          var parsed = JSON.parse(jsonScript.textContent || "{{}}");
          jsonPreview.textContent = JSON.stringify(parsed, null, 2);
        }} catch (_err) {{
          jsonPreview.textContent = "Error al leer JSON embebido.";
        }}
      }}
    }})();
  </script>
</body>
</html>
"""


def render_html_from_json_file(json_path: str | Path) -> str:
    """Lee un archivo JSON de informe generado por nac_validator y devuelve el HTML autocontenido."""
    raw = Path(json_path).read_text(encoding="utf-8")
    data = json.loads(raw)
    return render_html_report(data)
