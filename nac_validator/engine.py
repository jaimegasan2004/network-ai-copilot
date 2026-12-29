"""
Motor de integración con Batfish/Pybatfish para validación absoluta y diferencial.

Correcciones acumuladas:
- R1 (NAC-MVP-M02): aislamiento de snapshots y red por ejecución, sin colisiones y sin
  afectar el determinismo SHA-256.
- R2 (NAC-MVP-M02): validación estricta de ValidationConfig y rutas antes de consultar Batfish.
- R3 (NAC-MVP-M03): límite acotado `maxTraces`, conservación por flujo de cabecera efectiva,
  trazas recuperadas vs. disponibles (`TraceCount`) y detección de truncamiento o incoherencia.
- R4 (NAC-MVP-M03): extracción estructurada de los pasos de filtrado en cada traza (nodo,
  interfaz real de entrada/salida, nombre de filtro y dirección) para atribución verificable.
- Observación residual M03 (NAC-MVP-M04): conserva alineación 1:1 entre `flow_records` y
  `effective_headers` (sin descartar cabeceras ausentes) y señala `MISSING_EFFECTIVE_HEADER`.
- R6 (NAC-MVP-M04): extrae cambios de ACL asignadas a interfaces (`Incoming_Filter_Name` y
  `Outgoing_Filter_Name`) y propiedades funcionales, distingue consultas diferenciales
  `EXECUTED`, `SKIPPED`, `INCOMPLETE` y `FAILED`, y separa evidencias nativas del impacto
  observado por política.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
import shutil
import tempfile
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pandas as pd
import pybatfish
import requests
from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints, PathConstraints

from . import __version__ as ENGINE_VERSION
from .completeness import evaluate_completeness
from .evaluator import (
    classify_policy_transition,
    evaluate_policy_on_snapshot,
    summarize_overall_verdict,
)
from .models import PolicySpec, ValidationConfig, validate_max_traces, validate_validation_config

_TOKEN_SANITIZE_RE = re.compile(r"[^A-Za-z0-9_.-]+")

ALLOWED_LOCAL_BATFISH_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class BatfishOperationalError(RuntimeError):
    """Error operativo al comunicarse con el servicio local de Batfish."""


def validate_batfish_host(host: Any) -> str:
    """
    Restringe estrictamente las conexiones de Batfish al entorno local autorizado
    (127.0.0.1, localhost, ::1) para evitar fugas hacia la red local o externa.
    """
    if not isinstance(host, str) or not host.strip():
        raise ValueError("batfish_host debe ser una cadena no vacía.")
    if host != host.strip() or any(ch.isspace() for ch in host):
        raise ValueError(f"Host Batfish inválido (contiene espacios): {host!r}.")
    normalized = host.lower()
    if normalized not in ALLOWED_LOCAL_BATFISH_HOSTS:
        raise ValueError(
            f"Host Batfish no autorizado: {host!r}. "
            f"Solo se permiten direcciones locales autorizadas: {sorted(ALLOWED_LOCAL_BATFISH_HOSTS)}."
        )
    return normalized


def compute_directory_fingerprint(directory: Path) -> dict[str, Any]:
    """
    Calcula una huella SHA-256 determinista del contenido de un directorio de snapshot
    (rutas relativas en formato POSIX y bytes exactos), independiente de la ruta absoluta.
    """
    hasher = hashlib.sha256()
    files = sorted(
        (p for p in directory.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(directory).as_posix(),
    )
    for file_path in files:
        rel_posix = file_path.relative_to(directory).as_posix()
        hasher.update(rel_posix.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(file_path.read_bytes())
        hasher.update(b"\x00")
    return {
        "sha256": hasher.hexdigest(),
        "file_count": len(files),
    }


def compute_config_fingerprint(config: ValidationConfig) -> str:
    """Calcula una huella SHA-256 determinista de la configuración normalizada de políticas."""
    return sha256_of_data(asdict(config))


def compute_analyzed_files_fingerprint(
    staged_dir: Path,
    parse_status_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Calcula la huella SHA-256 exacta de los archivos reportados por Batfish en
    `fileParseStatus` dentro de la copia congelada de staging (H3 - NAC-MVP-M06-R1).
    """
    rel_names = sorted(
        {
            str(r["File_Name"]).replace("\\", "/").lstrip("/")
            for r in parse_status_rows
            if r.get("File_Name")
        }
    )
    resolved_root = staged_dir.resolve()
    hasher = hashlib.sha256()
    matched_count = 0
    missing_in_stage: list[str] = []

    for rel_name in rel_names:
        candidate = (resolved_root / rel_name).resolve()
        try:
            candidate.relative_to(resolved_root)
        except ValueError:
            missing_in_stage.append(rel_name)
            continue
        if candidate.is_file():
            hasher.update(rel_name.encode("utf-8"))
            hasher.update(b"\x00")
            hasher.update(candidate.read_bytes())
            hasher.update(b"\x00")
            matched_count += 1
        else:
            missing_in_stage.append(rel_name)

    return {
        "sha256": hasher.hexdigest() if matched_count > 0 else None,
        "file_count": matched_count,
        "reported_count": len(rel_names),
        "missing_in_stage": missing_in_stage,
    }


def _stage_snapshot_copy(source_dir: Path, stage_root: Path, role: str) -> Path:
    """
    Crea una copia privada inmutable del snapshot en `stage_root` antes de calcular
    huellas e invocar Batfish, eliminando la ventana TOCTOU (H3). Conserva los dos
    últimos segmentos sanitizados del path para legibilidad y compatibilidad.
    """
    parent_seg = _sanitize_bf_token(source_dir.parent.name, role)[:24]
    leaf_seg = _sanitize_bf_token(source_dir.name, role)[:32]
    dest = stage_root / role / parent_seg / leaf_seg
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source_dir, dest, symlinks=False)
    return dest

_FILTER_TYPE_TO_DIRECTION: dict[str, str] = {
    "INGRESS_FILTER": "in",
    "EGRESS_FILTER": "out",
}


def _sanitize_bf_token(raw: str, fallback: str = "item") -> str:
    cleaned = _TOKEN_SANITIZE_RE.sub("_", raw.strip()).strip("_.-")
    return (cleaned or fallback)[:48]


def normalize_value(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, (str, int, float, bool)):
        return val
    if isinstance(val, (list, tuple)):
        return [normalize_value(x) for x in val]
    if isinstance(val, dict):
        return {
            str(k): normalize_value(v)
            for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
        }
    try:
        if pd.isna(val):
            return None
    except (TypeError, ValueError):
        pass
    return str(val)


def df_to_records(df: pd.DataFrame) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for _, row in df.iterrows():
        records.append({str(col): normalize_value(row[col]) for col in df.columns})
    records.sort(key=lambda r: json.dumps(r, sort_keys=True, ensure_ascii=False))
    return records


def sha256_of_data(data: Any) -> str:
    payload = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def build_header_constraints(policy: PolicySpec) -> HeaderConstraints:
    kwargs: dict[str, Any] = {
        "srcIps": policy.src_ip,
        "dstIps": policy.dst_ip,
        "ipProtocols": [policy.protocol],
    }
    if policy.dst_port is not None:
        kwargs["dstPorts"] = str(policy.dst_port)
    return HeaderConstraints(**kwargs)


def _extract_effective_header(flow_obj: Any) -> dict[str, Any] | None:
    """Extrae la cabecera efectiva IPv4/L4 del objeto Flow de Pybatfish (o dict equivalente)."""
    if flow_obj is None:
        return None
    if isinstance(flow_obj, dict):
        return {
            "ingress_node": flow_obj.get("ingress_node") if "ingress_node" in flow_obj else flow_obj.get("ingressNode"),
            "ingress_interface": (
                flow_obj.get("ingress_interface") if "ingress_interface" in flow_obj else flow_obj.get("ingressInterface")
            ),
            "ingress_vrf": flow_obj.get("ingress_vrf") if "ingress_vrf" in flow_obj else flow_obj.get("ingressVrf"),
            "src_ip": flow_obj.get("src_ip") if "src_ip" in flow_obj else flow_obj.get("srcIp"),
            "dst_ip": flow_obj.get("dst_ip") if "dst_ip" in flow_obj else flow_obj.get("dstIp"),
            "ip_protocol": flow_obj.get("ip_protocol") if "ip_protocol" in flow_obj else flow_obj.get("ipProtocol"),
            "src_port": flow_obj.get("src_port") if "src_port" in flow_obj else flow_obj.get("srcPort"),
            "dst_port": flow_obj.get("dst_port") if "dst_port" in flow_obj else flow_obj.get("dstPort"),
            "icmp_code": flow_obj.get("icmp_code") if "icmp_code" in flow_obj else flow_obj.get("icmpCode"),
            "icmp_type": flow_obj.get("icmp_type") if "icmp_type" in flow_obj else flow_obj.get("icmpVar"),
        }
    if hasattr(flow_obj, "srcIp") and hasattr(flow_obj, "dstIp") and hasattr(flow_obj, "ipProtocol"):
        return {
            "ingress_node": getattr(flow_obj, "ingressNode", None),
            "ingress_interface": getattr(flow_obj, "ingressInterface", None),
            "ingress_vrf": getattr(flow_obj, "ingressVrf", None),
            "src_ip": getattr(flow_obj, "srcIp", None),
            "dst_ip": getattr(flow_obj, "dstIp", None),
            "ip_protocol": getattr(flow_obj, "ipProtocol", None),
            "src_port": getattr(flow_obj, "srcPort", None),
            "dst_port": getattr(flow_obj, "dstPort", None),
            "icmp_code": getattr(flow_obj, "icmpCode", None),
            "icmp_type": getattr(flow_obj, "icmpVar", None),
        }
    return None


def _parse_trace_count_value(raw_val: Any) -> tuple[int | None, str | None]:
    """
    Valida estrictamente el valor de TraceCount devuelto por Batfish.
    Retorna (valor_int, codigo_error_si_invalido).
    """
    if raw_val is None:
        return None, "MISSING_TRACE_COUNT"
    try:
        if pd.isna(raw_val):
            return None, "MISSING_TRACE_COUNT"
    except (TypeError, ValueError):
        pass
    if type(raw_val) is bool:
        return None, "INVALID_TRACE_COUNT"
    if isinstance(raw_val, int):
        n = int(raw_val)
    elif hasattr(raw_val, "item") and isinstance(raw_val.item(), int) and type(raw_val.item()) is not bool:
        n = int(raw_val.item())
    else:
        return None, "INVALID_TRACE_COUNT"
    if n < 0:
        return None, "INVALID_TRACE_COUNT"
    return n, None


def _extract_structured_trace(trace_obj: Any) -> dict[str, Any]:
    """
    Extrae estructura verificable de una traza de Batfish (o mock equivalente):
    - disposition
    - lista ordenada de nodos atravesados (hops)
    - final_node y final_interface (destino efectivo donde se aceptó/terminó el paquete)
    - permitted_filters: lista de filtros que PERMITIERON el paquete en el recorrido
    - deny_attribution: punto real de bloqueo {node, interface, filter_name, direction, filter_type}
    - text: representación legible determinista
    """
    disp = getattr(trace_obj, "disposition", None)
    text = str(trace_obj)
    if disp is None:
        disp = text.splitlines()[0].strip() if text else "NO_TRACE"
    disp_str = str(disp)

    hops_attr = getattr(trace_obj, "hops", None)
    hop_nodes: list[str] = []
    final_node: str | None = None
    final_interface: str | None = None
    deny_attribution: dict[str, Any] | None = None
    permitted_filters: list[dict[str, Any]] = []

    if hops_attr:
        current_out_iface: str | None = None
        for hop in hops_attr:
            node_name = getattr(hop, "node", None)
            if node_name is not None:
                node_str = str(node_name)
                hop_nodes.append(node_str)
                final_node = node_str
            else:
                node_str = None

            current_in_iface: str | None = None
            current_out_iface = None

            steps = getattr(hop, "steps", None) or []
            for step in steps:
                action = str(getattr(step, "action", ""))
                detail = getattr(step, "detail", None)
                if detail is None:
                    continue

                if hasattr(detail, "inputInterface") and not hasattr(detail, "filter"):
                    in_if = getattr(detail, "inputInterface", None)
                    if in_if:
                        current_in_iface = str(in_if)

                if hasattr(detail, "forwardingDetail") or hasattr(detail, "outputInterface"):
                    fd = getattr(detail, "forwardingDetail", None)
                    out_if = getattr(fd, "outputInterface", None) if fd is not None else None
                    if not out_if:
                        out_if = getattr(detail, "outputInterface", None)
                    if out_if:
                        current_out_iface = str(out_if)

                if action == "ACCEPTED" and hasattr(detail, "interface"):
                    acc_if = getattr(detail, "interface", None)
                    if acc_if:
                        final_interface = str(acc_if)

                if hasattr(detail, "filter") and hasattr(detail, "filterType"):
                    fname = getattr(detail, "filter", None)
                    ftype = str(getattr(detail, "filterType", "") or "")
                    direction = _FILTER_TYPE_TO_DIRECTION.get(ftype)
                    if direction == "in":
                        filter_iface = getattr(detail, "inputInterface", None) or current_in_iface
                    elif direction == "out":
                        filter_iface = current_out_iface
                    else:
                        filter_iface = None

                    filter_record = {
                        "node": node_str,
                        "interface": str(filter_iface) if filter_iface else None,
                        "filter_name": str(fname) if fname else None,
                        "direction": direction,
                        "filter_type": ftype or None,
                    }
                    if action == "PERMITTED":
                        permitted_filters.append(filter_record)
                    elif action == "DENIED":
                        deny_attribution = filter_record
                        if filter_iface:
                            final_interface = str(filter_iface)

        if final_interface is None and current_out_iface:
            final_interface = current_out_iface

    return {
        "disposition": disp_str,
        "hops": hop_nodes,
        "final_node": final_node,
        "final_interface": final_interface,
        "deny_attribution": deny_attribution,
        "permitted_filters": permitted_filters,
        "text": text,
    }


def extract_all_traces(
    trace_df: pd.DataFrame,
    requested_max_traces: int | None = None,
) -> dict[str, Any]:
    """
    Extrae TODAS las trazas de TODAS las filas devueltas por traceroute, conservando
    por cada flujo su cabecera efectiva (sin descartar ausentes), trazas recuperadas,
    trazas disponibles (TraceCount), cobertura y atribución estructurada de filtros ACL.
    """
    flow_records: list[dict[str, Any]] = []
    coverage_issues: list[str] = []
    flow_identity_issues: list[str] = []

    has_trace_count_col = "TraceCount" in trace_df.columns

    if trace_df.empty:
        coverage_issues.append("EMPTY_RESPONSE")
    else:
        for _, row in trace_df.iterrows():
            flow_obj = row.get("Flow")
            flow_str = str(flow_obj) if flow_obj is not None else ""
            effective_header = _extract_effective_header(flow_obj)
            if effective_header is None and "MISSING_EFFECTIVE_HEADER" not in flow_identity_issues:
                flow_identity_issues.append("MISSING_EFFECTIVE_HEADER")

            row_traces = row.get("Traces")
            if row_traces is None:
                row_traces = []
            structured_traces = [_extract_structured_trace(t) for t in row_traces]
            structured_traces.sort(
                key=lambda t: (
                    t["disposition"],
                    tuple(t["hops"]),
                    json.dumps(t["deny_attribution"], sort_keys=True, ensure_ascii=False),
                    t["text"],
                )
            )
            retrieved = len(structured_traces)

            if not has_trace_count_col:
                available: int | None = None
                tc_err: str | None = "MISSING_TRACE_COUNT"
            else:
                available, tc_err = _parse_trace_count_value(row.get("TraceCount"))

            row_issues: list[str] = []
            if tc_err is not None:
                row_issues.append(tc_err)
                coverage_status = "UNKNOWN_TOTAL" if tc_err == "MISSING_TRACE_COUNT" else "INCONSISTENT_COUNT"
                row_complete = False
            elif retrieved == 0 and available == 0:
                row_issues.append("EMPTY_TRACE_LIST")
                coverage_status = "EMPTY"
                row_complete = False
            elif available is not None and retrieved < available:
                row_issues.append("TRUNCATED_TRACES")
                coverage_status = "TRUNCATED"
                row_complete = False
            elif available is not None and retrieved > available:
                row_issues.append("INCONSISTENT_TRACE_COUNT")
                coverage_status = "INCONSISTENT_COUNT"
                row_complete = False
            else:
                coverage_status = "COMPLETE"
                row_complete = True

            for iss in row_issues:
                if iss not in coverage_issues:
                    coverage_issues.append(iss)

            flow_records.append(
                {
                    "flow_str": flow_str,
                    "effective_header": effective_header,
                    "available_trace_count": available,
                    "retrieved_trace_count": retrieved,
                    "coverage_complete": row_complete,
                    "coverage_status": coverage_status,
                    "coverage_issues": row_issues,
                    "dispositions": [t["disposition"] for t in structured_traces],
                    "traces": structured_traces,
                }
            )

    flow_records.sort(key=lambda fr: (fr["flow_str"], fr["retrieved_trace_count"]))

    all_traces: list[dict[str, Any]] = []
    for fr in flow_records:
        all_traces.extend(fr["traces"])

    retrieved_total = len(all_traces)
    if flow_records and all(fr["available_trace_count"] is not None for fr in flow_records):
        available_total: int | None = sum(int(fr["available_trace_count"]) for fr in flow_records)
    else:
        available_total = None

    overall_coverage_complete = bool(flow_records) and all(fr["coverage_complete"] for fr in flow_records)
    if not flow_records and "EMPTY_RESPONSE" not in coverage_issues:
        coverage_issues.append("EMPTY_RESPONSE")

    return {
        "requested_max_traces": requested_max_traces,
        "flow_records": flow_records,
        "flows": [fr["flow_str"] for fr in flow_records],
        # Conservamos 1:1 con flow_records (incluyendo None si falta cabecera efectiva)
        "effective_headers": [fr["effective_header"] for fr in flow_records],
        "flow_identity_issues": sorted(set(flow_identity_issues)),
        "trace_count": retrieved_total,
        "retrieved_trace_count": retrieved_total,
        "available_trace_count": available_total,
        "coverage_complete": overall_coverage_complete,
        "coverage_issues": sorted(set(coverage_issues)),
        "dispositions": [t["disposition"] for t in all_traces],
        "traces": [t["text"] for t in all_traces],
        "structured_traces": all_traces,
    }


def _collect_snapshot_state(
    bf: Session,
    snapshot_id: str,
    snapshot_label: str,
    config: ValidationConfig,
    effective_max_traces: int,
) -> dict[str, Any]:
    """
    Recopila estado, completitud y trazas de todas las políticas para un snapshot.
    Usa snapshot_id para consultar Batfish y snapshot_label para el informe determinista.
    """
    bf.set_snapshot(snapshot_id)

    parse_status_rows = df_to_records(bf.q.fileParseStatus().answer().frame())
    parse_warning_rows = df_to_records(bf.q.parseWarning().answer().frame())
    init_issue_rows = df_to_records(bf.q.initIssues().answer().frame())
    undef_ref_rows = df_to_records(bf.q.undefinedReferences().answer().frame())

    node_df = bf.q.nodeProperties().answer().frame()
    node_cols = [c for c in ["Node", "Configuration_Format", "Interfaces"] if c in node_df.columns]
    node_rows = df_to_records(node_df[node_cols] if node_cols else node_df)

    iface_df = bf.q.interfaceProperties().answer().frame()
    iface_cols = [
        c
        for c in [
            "Interface",
            "Active",
            "Admin_Up",
            "Primary_Address",
            "Description",
            "Incoming_Filter_Name",
            "Outgoing_Filter_Name",
            "VRF",
        ]
        if c in iface_df.columns
    ]
    interface_rows = df_to_records(iface_df[iface_cols] if iface_cols else iface_df)

    l3_edge_rows = df_to_records(bf.q.layer3Edges().answer().frame())
    ospf_rows = df_to_records(bf.q.ospfSessionCompatibility().answer().frame())
    routes_df = bf.q.routes().answer().frame()
    routes_rows = df_to_records(routes_df)

    completeness = evaluate_completeness(
        snapshot_name=snapshot_label,
        inventory=config.inventory,
        rules=config.completeness_rules,
        parse_status_rows=parse_status_rows,
        parse_warning_rows=parse_warning_rows,
        init_issue_rows=init_issue_rows,
        undefined_ref_rows=undef_ref_rows,
        node_rows=node_rows,
        interface_rows=interface_rows,
        l3_edge_rows=l3_edge_rows,
    )

    present_nodes_set = set(completeness["present_nodes"])
    policy_traces: dict[str, dict[str, Any]] = {}
    for pol in config.policies:
        if pol.start_location not in present_nodes_set:
            policy_traces[pol.id] = {
                "requested_max_traces": effective_max_traces,
                "flow_records": [],
                "flows": [],
                "effective_headers": [],
                "flow_identity_issues": ["MISSING_START_LOCATION"],
                "trace_count": 0,
                "retrieved_trace_count": 0,
                "available_trace_count": None,
                "coverage_complete": False,
                "coverage_issues": ["MISSING_START_LOCATION"],
                "dispositions": [],
                "traces": [],
                "structured_traces": [],
                "note": f"start_location '{pol.start_location}' no existe en el snapshot.",
            }
            continue
        headers = build_header_constraints(pol)
        tr_df = (
            bf.q.traceroute(
                startLocation=pol.start_location,
                headers=headers,
                maxTraces=effective_max_traces,
            )
            .answer()
            .frame()
        )
        policy_traces[pol.id] = extract_all_traces(tr_df, requested_max_traces=effective_max_traces)

    return {
        "snapshot": snapshot_label,
        "completeness": completeness,
        "summary_counts": {
            "nodes": len(node_rows),
            "interfaces": len(interface_rows),
            "l3_edges": len(l3_edge_rows),
            "ospf_sessions": len(ospf_rows),
            "routes": len(routes_rows),
        },
        "parse_status": parse_status_rows,
        "parse_warnings": parse_warning_rows,
        "init_issues": init_issue_rows,
        "undefined_references": undef_ref_rows,
        "policy_traces": policy_traces,
    }


def _collect_differential_evidence(
    bf: Session,
    ref_id: str,
    cand_id: str,
    config: ValidationConfig,
    ref_state: dict[str, Any],
    cand_state: dict[str, Any],
) -> dict[str, Any]:
    """
    Ejecuta consultas diferenciales nativas de Batfish diferenciando explícitamente
    estados EXECUTED, SKIPPED, INCOMPLETE y FAILED, e incorporando cambios en filtros
    asignados a interfaces (Incoming_Filter_Name / Outgoing_Filter_Name) y propiedades
    funcionales de interfaz.
    """
    ref_nodes = set(ref_state["completeness"]["present_nodes"])
    cand_nodes = set(cand_state["completeness"]["present_nodes"])
    common_nodes = ref_nodes & cand_nodes
    nodes_differ = ref_nodes != cand_nodes

    # 1. differentialReachability por cada política configurada
    per_policy_diff_reach: dict[str, dict[str, Any]] = {}
    total_diff_reach_rows = 0
    dr_exec = 0
    dr_skip = 0
    dr_fail = 0
    for pol in config.policies:
        if pol.start_location not in common_nodes:
            dr_skip += 1
            per_policy_diff_reach[pol.id] = {
                "status": "SKIPPED",
                "reason": f"start_location '{pol.start_location}' ausente en nodos comunes.",
                "row_count": 0,
                "rows": [],
            }
            continue
        try:
            headers = build_header_constraints(pol)
            df = bf.q.differentialReachability(
                pathConstraints=PathConstraints(startLocation=pol.start_location),
                headers=headers,
            ).answer(snapshot=cand_id, reference_snapshot=ref_id).frame()
            rows = df_to_records(df)
            total_diff_reach_rows += len(rows)
            dr_exec += 1
            per_policy_diff_reach[pol.id] = {
                "status": "EXECUTED",
                "reason": None,
                "row_count": len(rows),
                "rows": rows,
            }
        except Exception as exc:  # noqa: BLE001
            dr_fail += 1
            per_policy_diff_reach[pol.id] = {
                "status": "FAILED",
                "reason": f"{type(exc).__name__}: {exc}",
                "row_count": 0,
                "rows": [],
            }

    if dr_fail > 0:
        dr_overall_status = "FAILED"
        dr_overall_details = f"{dr_fail} consulta(s) fallida(s), {dr_exec} ejecutada(s), {dr_skip} omitida(s)."
    elif dr_exec == 0 and dr_skip > 0:
        dr_overall_status = "SKIPPED"
        dr_overall_details = f"Todas las consultas ({dr_skip}) omitidas por ausencia de start_location común."
    elif dr_skip > 0:
        dr_overall_status = "INCOMPLETE"
        dr_overall_details = f"{dr_exec} ejecutada(s), {dr_skip} omitida(s) por start_location ausente."
    else:
        dr_overall_status = "EXECUTED"
        dr_overall_details = f"{dr_exec}/{len(config.policies)} políticas consultadas."

    # 2. compareFilters sobre nodos/filtros configurados
    cf_kwargs: dict[str, Any] = {}
    cf_missing_nodes: list[str] = []
    cf_scope = "RESTRICTED" if (config.compare_filter_nodes or config.compare_filter_names) else "ALL_COMMON_FILTERS"
    if config.compare_filter_nodes:
        valid_cf_nodes = [n for n in config.compare_filter_nodes if n in common_nodes]
        cf_missing_nodes = sorted(set(config.compare_filter_nodes) - common_nodes)
        if valid_cf_nodes:
            cf_kwargs["nodes"] = ",".join(valid_cf_nodes)
        else:
            cf_kwargs["nodes"] = None
    if config.compare_filter_names:
        cf_kwargs["filters"] = ",".join(config.compare_filter_names)

    cf_details = ""
    if config.compare_filter_nodes and cf_kwargs.get("nodes") is None:
        compare_filters_status = "SKIPPED"
        compare_filters_rows: list[dict[str, Any]] = []
        cf_details = f"Nodos objetivo ausentes en nodos comunes: {cf_missing_nodes}."
    else:
        try:
            cf_df = bf.q.compareFilters(**{k: v for k, v in cf_kwargs.items() if v is not None}).answer(
                snapshot=cand_id, reference_snapshot=ref_id
            ).frame()
            compare_filters_rows = df_to_records(cf_df)
            if cf_missing_nodes:
                compare_filters_status = "INCOMPLETE"
                cf_details = (
                    f"Ejecutada parcialmente; nodos solicitados ausentes: {cf_missing_nodes}. "
                    f"Nota: compareFilters solo compara filtros presentes en ambos snapshots."
                )
            elif cf_scope == "RESTRICTED":
                compare_filters_status = "INCOMPLETE"
                cf_details = (
                    f"Alcance acotado a compare_filter_nodes={list(config.compare_filter_nodes)} / "
                    f"compare_filter_names={list(config.compare_filter_names)} "
                    f"(no cubre filtros nuevos ni nodos fuera del alcance)."
                )
            else:
                compare_filters_status = "EXECUTED"
                cf_details = "Ejecutada sobre todos los filtros comunes presentes en ambos snapshots."
        except Exception as exc:  # noqa: BLE001
            compare_filters_status = "FAILED"
            compare_filters_rows = []
            cf_details = f"{type(exc).__name__}: {exc}"

    # 3. Rutas diferenciales (RIB diff)
    try:
        routes_diff_df = bf.q.routes().answer(snapshot=cand_id, reference_snapshot=ref_id).frame()
        routes_diff_rows = df_to_records(routes_diff_df)
        if nodes_differ:
            routes_status = "INCOMPLETE"
            routes_details = "Ejecutada con inventario de nodos distinto entre referencia y candidato."
        else:
            routes_status = "EXECUTED"
            routes_details = "Ejecutada sobre el inventario completo común."
    except Exception as exc:  # noqa: BLE001
        routes_diff_rows = []
        routes_status = "FAILED"
        routes_details = f"{type(exc).__name__}: {exc}"

    # 4. Propiedades de interfaz diferenciales (filtros in/out, propiedades funcionales y Description)
    description_changed_interfaces: list[str] = []
    filter_attachment_changes: list[dict[str, Any]] = []
    functional_interface_changes: list[dict[str, Any]] = []
    iface_row_count = 0
    try:
        iface_diff_df = bf.q.interfaceProperties().answer(
            snapshot=cand_id, reference_snapshot=ref_id
        ).frame()
        iface_row_count = len(iface_diff_df)
        if not iface_diff_df.empty and "Interface" in iface_diff_df.columns:
            for _, r in iface_diff_df.iterrows():
                iface_name = str(r["Interface"])
                if normalize_value(r.get("Snapshot_Description")) != normalize_value(
                    r.get("Reference_Description")
                ):
                    description_changed_interfaces.append(iface_name)

                # Cambios de filtros ACL asignados a interfaces (in / out) — R6
                for col_base, direction in (
                    ("Incoming_Filter_Name", "in"),
                    ("Outgoing_Filter_Name", "out"),
                ):
                    ref_col = f"Reference_{col_base}"
                    snap_col = f"Snapshot_{col_base}"
                    if ref_col in iface_diff_df.columns or snap_col in iface_diff_df.columns:
                        ref_f = normalize_value(r.get(ref_col))
                        snap_f = normalize_value(r.get(snap_col))
                        if ref_f != snap_f:
                            filter_attachment_changes.append(
                                {
                                    "interface": iface_name,
                                    "direction": direction,
                                    "reference_filter": ref_f,
                                    "candidate_filter": snap_f,
                                }
                            )

                # Otros cambios funcionales relevantes de interfaz (Active, Admin_Up, Primary_Address)
                for col_base in ("Active", "Admin_Up", "Primary_Address"):
                    ref_col = f"Reference_{col_base}"
                    snap_col = f"Snapshot_{col_base}"
                    if ref_col in iface_diff_df.columns or snap_col in iface_diff_df.columns:
                        ref_v = normalize_value(r.get(ref_col))
                        snap_v = normalize_value(r.get(snap_col))
                        if ref_v != snap_v:
                            functional_interface_changes.append(
                                {
                                    "interface": iface_name,
                                    "property": col_base,
                                    "reference_value": ref_v,
                                    "candidate_value": snap_v,
                                }
                            )

        description_changed_interfaces.sort()
        filter_attachment_changes.sort(
            key=lambda x: (x["interface"], x["direction"], str(x["reference_filter"]), str(x["candidate_filter"]))
        )
        functional_interface_changes.sort(
            key=lambda x: (x["interface"], x["property"], str(x["reference_value"]), str(x["candidate_value"]))
        )
        if nodes_differ:
            iface_status = "INCOMPLETE"
            iface_details = "Ejecutada con inventario de nodos distinto entre referencia y candidato."
        else:
            iface_status = "EXECUTED"
            iface_details = "Ejecutada sobre todas las interfaces comunes (filtros in/out, estado y Description)."
    except Exception as exc:  # noqa: BLE001
        iface_status = "FAILED"
        iface_details = f"{type(exc).__name__}: {exc}"

    query_statuses = {
        "differential_reachability": {"status": dr_overall_status, "details": dr_overall_details},
        "compare_filters": {"status": compare_filters_status, "details": cf_details},
        "routes_differential": {"status": routes_status, "details": routes_details},
        "interface_properties_differential": {"status": iface_status, "details": iface_details},
    }

    return {
        "query_statuses": query_statuses,
        "per_policy_differential_reachability": per_policy_diff_reach,
        "total_differential_reachability_rows": total_diff_reach_rows,
        "compare_filters": {
            "status": compare_filters_status,
            "scope": cf_scope,
            "details": cf_details,
            "row_count": len(compare_filters_rows),
            "rows": compare_filters_rows,
        },
        "compare_filters_row_count": len(compare_filters_rows),
        "routes_differential": {
            "status": routes_status,
            "details": routes_details,
            "row_count": len(routes_diff_rows),
            "rows": routes_diff_rows,
        },
        "routes_diff_row_count": len(routes_diff_rows),
        "interface_properties_differential": {
            "status": iface_status,
            "details": iface_details,
            "row_count": iface_row_count,
            "filter_attachment_changes_count": len(filter_attachment_changes),
            "filter_attachment_changes": filter_attachment_changes,
            "functional_interface_changes_count": len(functional_interface_changes),
            "functional_interface_changes": functional_interface_changes,
            "description_changed_interfaces": description_changed_interfaces,
        },
        "filter_attachment_changes_count": len(filter_attachment_changes),
        "functional_interface_changes_count": len(functional_interface_changes),
    }


def _serialize_deny_enforcement(policy: PolicySpec) -> dict[str, Any] | None:
    if policy.expected_action != "deny":
        return None
    acl_dict = (
        {
            "node": policy.expected_acl.node,
            "interface": policy.expected_acl.interface,
            "filter_name": policy.expected_acl.filter_name,
            "direction": policy.expected_acl.direction,
        }
        if policy.expected_acl is not None
        else None
    )
    return {
        "deny_mode": policy.effective_deny_mode,
        "expected_acl": acl_dict,
    }


def validate_change(
    reference_dir: str | Path,
    candidate_dir: str | Path,
    config: ValidationConfig,
    batfish_host: str = "127.0.0.1",
    network_name: str = "nac_0003_validation",
    reference_name: str | None = None,
    candidate_name: str | None = None,
    session: Session | None = None,
    max_traces: int | None = None,
) -> dict[str, Any]:
    """
    Ejecuta la validación completa (absoluta + diferencial) de un cambio de red
    entre dos directorios de snapshot conforme a una configuración JSON externa.
    """
    validate_validation_config(config)
    effective_max_traces = (
        validate_max_traces(max_traces, "max_traces") if max_traces is not None else config.max_traces
    )

    ref_path = Path(reference_dir)
    cand_path = Path(candidate_dir)
    if not ref_path.is_dir():
        raise FileNotFoundError(f"Directorio de snapshot de referencia no encontrado: {ref_path}")
    if not cand_path.is_dir():
        raise FileNotFoundError(f"Directorio de snapshot candidato no encontrado: {cand_path}")

    if reference_name is not None and (not isinstance(reference_name, str) or not reference_name.strip()):
        raise ValueError("reference_name debe ser una cadena no vacía cuando se especifica.")
    if candidate_name is not None and (not isinstance(candidate_name, str) or not candidate_name.strip()):
        raise ValueError("candidate_name debe ser una cadena no vacía cuando se especifica.")
    if not isinstance(network_name, str) or not network_name.strip():
        raise ValueError("network_name debe ser una cadena no vacía.")
    normalized_host = validate_batfish_host(batfish_host)

    policy_fp = compute_config_fingerprint(config)
    t0 = time.perf_counter()

    ref_label = reference_name.strip() if reference_name is not None else ref_path.name
    cand_label = candidate_name.strip() if candidate_name is not None else cand_path.name

    run_id = uuid.uuid4().hex[:12]
    bf_network_id = f"{_sanitize_bf_token(network_name, 'nac')}__{run_id}"
    ref_bf_id = f"ref__{_sanitize_bf_token(ref_label, 'ref')}__{run_id}"
    cand_bf_id = f"cand__{_sanitize_bf_token(cand_label, 'cand')}__{run_id}"

    with tempfile.TemporaryDirectory(prefix=f"nac_st_{run_id[:6]}_") as stage_tmp:
        stage_root = Path(stage_tmp)
        try:
            staged_ref_path = _stage_snapshot_copy(ref_path, stage_root, "ref")
            staged_cand_path = _stage_snapshot_copy(cand_path, stage_root, "cand")
            ref_fp = compute_directory_fingerprint(staged_ref_path)
            cand_fp = compute_directory_fingerprint(staged_cand_path)
        except OSError as exc:
            raise BatfishOperationalError(
                f"No se pudo congelar una copia íntegra de los snapshots antes del análisis: {exc}"
            ) from exc

        try:
            bf = session if session is not None else Session(host=normalized_host)
            component_versions = bf.get_component_versions()
            bf.set_network(bf_network_id)
        except (requests.exceptions.RequestException, ConnectionError, TimeoutError, OSError) as exc:
            raise BatfishOperationalError(
                f"No se pudo conectar o inicializar el servicio local Batfish en {normalized_host}: {exc}"
            ) from exc

        try:
            try:
                t_ref = time.perf_counter()
                bf.init_snapshot(str(staged_ref_path), name=ref_bf_id, overwrite=False)
                ref_init_sec = round(time.perf_counter() - t_ref, 3)

                t_cand = time.perf_counter()
                bf.init_snapshot(str(staged_cand_path), name=cand_bf_id, overwrite=False)
                cand_init_sec = round(time.perf_counter() - t_cand, 3)

                # Verificación post-carga: la copia congelada enviada a Batfish no pudo alterarse
                if compute_directory_fingerprint(staged_ref_path) != ref_fp:
                    raise BatfishOperationalError(
                        "Integridad comprometida: la copia congelada de referencia cambió durante init_snapshot."
                    )
                if compute_directory_fingerprint(staged_cand_path) != cand_fp:
                    raise BatfishOperationalError(
                        "Integridad comprometida: la copia congelada de candidato cambió durante init_snapshot."
                    )

                ref_state = _collect_snapshot_state(bf, ref_bf_id, ref_label, config, effective_max_traces)
                cand_state = _collect_snapshot_state(bf, cand_bf_id, cand_label, config, effective_max_traces)
                diff_evidence = _collect_differential_evidence(
                    bf, ref_bf_id, cand_bf_id, config, ref_state, cand_state
                )

                ref_analyzed_fp = compute_analyzed_files_fingerprint(staged_ref_path, ref_state["parse_status"])
                cand_analyzed_fp = compute_analyzed_files_fingerprint(staged_cand_path, cand_state["parse_status"])
            except BatfishOperationalError:
                raise
            except (requests.exceptions.RequestException, ConnectionError, TimeoutError, OSError) as exc:
                raise BatfishOperationalError(
                    f"Fallo operativo durante la consulta a Batfish en {normalized_host}: {exc}"
                ) from exc
        finally:
            if hasattr(bf, "delete_network"):
                try:
                    bf.delete_network(bf_network_id)
                except Exception:  # noqa: BLE001
                    pass

    policy_results: list[dict[str, Any]] = []
    for pol in config.policies:
        ref_bundle = ref_state["policy_traces"][pol.id]
        cand_bundle = cand_state["policy_traces"][pol.id]
        ref_eval = evaluate_policy_on_snapshot(pol, ref_state["completeness"], ref_bundle)
        cand_eval = evaluate_policy_on_snapshot(pol, cand_state["completeness"], cand_bundle)
        transition = classify_policy_transition(ref_eval["status"], cand_eval["status"])
        diff_reach = diff_evidence["per_policy_differential_reachability"][pol.id]

        policy_results.append(
            {
                "id": pol.id,
                "description": pol.description,
                "category": pol.category,
                "expected_action": pol.expected_action,
                "deny_enforcement": _serialize_deny_enforcement(pol),
                "flow_spec": {
                    "start_location": pol.start_location,
                    "src_ip": pol.src_ip,
                    "dst_ip": pol.dst_ip,
                    "protocol": pol.protocol,
                    "dst_port": pol.dst_port,
                    "expected_dst_node": pol.expected_dst_node,
                },
                "reference": ref_eval,
                "candidate": cand_eval,
                "change_classification": transition,
                "evidence": {
                    "reference_traces": ref_bundle["traces"],
                    "candidate_traces": cand_bundle["traces"],
                    "reference_flows": ref_bundle["flow_records"],
                    "candidate_flows": cand_bundle["flow_records"],
                    "differential_reachability_status": diff_reach["status"],
                    "differential_reachability_rows": diff_reach["rows"],
                    "differential_reachability_count": diff_reach["row_count"],
                },
            }
        )

    summary = summarize_overall_verdict(
        ref_state["completeness"],
        cand_state["completeness"],
        policy_results,
        diff_evidence,
    )

    deterministic_payload = {
        "policy_set_name": config.name,
        "policy_set_description": config.description,
        "max_traces": effective_max_traces,
        "reference_snapshot": ref_label,
        "candidate_snapshot": cand_label,
        "versions": {
            "python": platform.python_version(),
            "pybatfish": pybatfish.__version__,
            "pandas": pd.__version__,
            "batfish_components": component_versions,
        },
        "summary": summary,
        "completeness": {
            "reference": ref_state["completeness"],
            "candidate": cand_state["completeness"],
        },
        "snapshot_metrics": {
            "reference": ref_state["summary_counts"],
            "candidate": cand_state["summary_counts"],
        },
        "policies": policy_results,
        "differential": {
            "query_statuses": diff_evidence["query_statuses"],
            "total_differential_reachability_rows": diff_evidence[
                "total_differential_reachability_rows"
            ],
            "compare_filters": diff_evidence["compare_filters"],
            "routes_differential": diff_evidence["routes_differential"],
            "interface_properties_differential": diff_evidence[
                "interface_properties_differential"
            ],
        },
    }

    total_sec = round(time.perf_counter() - t0, 3)
    return {
        "metadata": {
            "engine": "nac_validator",
            "engine_version": ENGINE_VERSION,
            "batfish_host": normalized_host,
            "network_name": network_name,
            "run_id": run_id,
            "batfish_network_id": bf_network_id,
            "reference_snapshot_id": ref_bf_id,
            "candidate_snapshot_id": cand_bf_id,
            "input_fingerprints": {
                "reference_snapshot_sha256": ref_fp["sha256"],
                "reference_file_count": ref_fp["file_count"],
                "reference_analyzed_files_sha256": ref_analyzed_fp["sha256"],
                "reference_analyzed_file_count": ref_analyzed_fp["file_count"],
                "candidate_snapshot_sha256": cand_fp["sha256"],
                "candidate_file_count": cand_fp["file_count"],
                "candidate_analyzed_files_sha256": cand_analyzed_fp["sha256"],
                "candidate_analyzed_file_count": cand_analyzed_fp["file_count"],
                "policy_config_sha256": policy_fp,
                "staged_integrity_verified": True,
            },
            "timings_seconds": {
                "reference_init": ref_init_sec,
                "candidate_init": cand_init_sec,
                "total": total_sec,
            },
            "deterministic_sha256": sha256_of_data(deterministic_payload),
        },
        "result": deterministic_payload,
    }
