"""
Compuerta de completitud y calidad de parsing aplicable a CUALQUIER snapshot
(tanto de referencia como candidato).
"""

from __future__ import annotations

from typing import Any

from .models import CompletenessRules, InventorySpec


def evaluate_completeness(
    snapshot_name: str,
    inventory: InventorySpec,
    rules: CompletenessRules,
    parse_status_rows: list[dict[str, Any]],
    parse_warning_rows: list[dict[str, Any]],
    init_issue_rows: list[dict[str, Any]],
    undefined_ref_rows: list[dict[str, Any]],
    node_rows: list[dict[str, Any]],
    interface_rows: list[dict[str, Any]],
    l3_edge_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Evalúa si un snapshot contiene información suficiente y fiable para
    emitir veredictos PASS/FAIL. Si falla, el snapshot queda marcado como
    incompleto (complete=False) y sus políticas deben pasar a UNKNOWN.
    """
    issues: list[dict[str, Any]] = []

    # 1. Nodos presentes vs inventario requerido
    present_nodes = sorted({str(r["Node"]) for r in node_rows if r.get("Node") is not None})
    missing_nodes = sorted(set(inventory.required_nodes) - set(present_nodes))
    if missing_nodes:
        issues.append(
            {
                "code": "MISSING_REQUIRED_NODES",
                "severity": "CRITICAL",
                "details": f"Nodos obligatorios ausentes: {missing_nodes}",
                "items": missing_nodes,
            }
        )

    # 2. Filtros obligatorios (entrada/salida) en interfaces esperadas
    iface_map: dict[str, dict[str, Any]] = {
        str(r["Interface"]): r for r in interface_rows if r.get("Interface") is not None
    }
    missing_filters: list[dict[str, Any]] = []
    for req_f in inventory.required_filters:
        row = iface_map.get(req_f.interface)
        col = "Incoming_Filter_Name" if req_f.direction == "in" else "Outgoing_Filter_Name"
        actual_filter = row.get(col) if row is not None else None
        if actual_filter != req_f.filter_name:
            missing_filters.append(
                {
                    "interface": req_f.interface,
                    "direction": req_f.direction,
                    "expected_filter": req_f.filter_name,
                    "actual_filter": actual_filter,
                }
            )
    if missing_filters:
        issues.append(
            {
                "code": "MISSING_REQUIRED_FILTERS",
                "severity": "CRITICAL",
                "details": f"Filtros obligatorios ausentes o no aplicados: {len(missing_filters)}",
                "items": missing_filters,
            }
        )

    # 3. Hosts finales conectados en L3
    connected_nodes: set[str] = set()
    for edge in l3_edge_rows:
        for key in ("Interface", "Remote_Interface"):
            val = edge.get(key)
            if val:
                connected_nodes.add(str(val).split("[")[0])
    disconnected_hosts = sorted(set(inventory.required_connected_hosts) - connected_nodes)
    if disconnected_hosts:
        issues.append(
            {
                "code": "DISCONNECTED_REQUIRED_HOSTS",
                "severity": "CRITICAL",
                "details": f"Hosts obligatorios sin enlace L3 activo: {disconnected_hosts}",
                "items": disconnected_hosts,
            }
        )

    # 4. Estado de parsing de archivos (FAILED / UNSUPPORTED / PARTIALLY_UNRECOGNIZED)
    bad_parse_files = [
        {
            "file": r.get("File_Name"),
            "status": r.get("Status"),
            "format": r.get("File_Format"),
        }
        for r in parse_status_rows
        if str(r.get("Status", "")).upper() != "PASSED"
    ]
    if rules.fail_on_parse_errors and bad_parse_files:
        issues.append(
            {
                "code": "FILE_PARSE_NOT_PASSED",
                "severity": "CRITICAL",
                "details": f"Archivos con estado de parsing distinto de PASSED: {len(bad_parse_files)}",
                "items": bad_parse_files,
            }
        )

    # 5. Advertencias de parsing relevantes (filtrando patrones explícitamente ignorados si existen)
    relevant_parse_warnings: list[dict[str, Any]] = []
    for w in parse_warning_rows:
        text_blob = f"{w.get('Text', '')} {w.get('Comment', '')}"
        if any(sub in text_blob for sub in rules.ignored_parse_warning_substrings):
            continue
        relevant_parse_warnings.append(w)

    if rules.fail_on_parse_warnings and relevant_parse_warnings:
        issues.append(
            {
                "code": "RELEVANT_PARSE_WARNINGS",
                "severity": "HIGH",
                "details": f"Advertencias de parsing relevantes detectadas: {len(relevant_parse_warnings)}",
                "items": relevant_parse_warnings,
            }
        )

    # 6. Incidencias de inicialización (initIssues)
    if rules.fail_on_init_issues and init_issue_rows:
        issues.append(
            {
                "code": "INIT_ISSUES_PRESENT",
                "severity": "HIGH",
                "details": f"Incidencias de inicialización (initIssues): {len(init_issue_rows)}",
                "items": init_issue_rows,
            }
        )

    # 7. Referencias indefinidas (ej. ACL aplicada pero no definida)
    if rules.fail_on_undefined_references and undefined_ref_rows:
        issues.append(
            {
                "code": "UNDEFINED_REFERENCES",
                "severity": "CRITICAL",
                "details": f"Referencias indefinidas en configuraciones: {len(undefined_ref_rows)}",
                "items": undefined_ref_rows,
            }
        )

    return {
        "snapshot": snapshot_name,
        "complete": len(issues) == 0,
        "present_nodes": present_nodes,
        "missing_nodes": missing_nodes,
        "missing_filters": missing_filters,
        "disconnected_hosts": disconnected_hosts,
        "bad_parse_files": bad_parse_files,
        "relevant_parse_warnings_count": len(relevant_parse_warnings),
        "init_issues_count": len(init_issue_rows),
        "undefined_references_count": len(undefined_ref_rows),
        "issues": issues,
    }
