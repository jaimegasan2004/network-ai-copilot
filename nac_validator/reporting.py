"""
Generación de informes estructurados en JSON, legibles en Markdown y autocontenidos
en HTML con paridad entre los tres formatos (R6 - NAC-MVP-M04 + NAC-MVP-M05).

Protecciones de salida (NAC-MVP-M05):
- Validación estricta del nombre base (`stem`) frente a path traversal y nombres reservados.
- Protección frente a sobrescritura accidental (`overwrite=False` por defecto).
- Escritura atómica del trío JSON/Markdown/HTML para evitar informes parcialmente obsoletos.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator, NamedTuple

from .html_report import render_html_report

_LOCK_RETRY_SECONDS = 2.0
_LOCK_RETRY_STEP = 0.05
_MAX_MD_ROUTE_DIFF_ROWS = 50

_SAFE_STEM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


class ReportPaths(NamedTuple):
    json_path: Path
    md_path: Path
    html_path: Path


def validate_report_stem(stem: Any) -> str:
    """
    Valida que `stem` sea un nombre de archivo simple y seguro, impidiendo path traversal
    ('../', separadores de ruta, unidades Windows, caracteres de control o nombres reservados).
    """
    if not isinstance(stem, str) or not stem:
        raise ValueError("El parámetro 'stem' debe ser una cadena no vacía.")
    if stem != stem.strip():
        raise ValueError(f"El parámetro 'stem' no puede contener espacios al inicio o al final: {stem!r}.")
    if any(sep in stem for sep in ("/", "\\", ":", "\x00")) or ".." in stem:
        raise ValueError(
            f"Nombre de archivo 'stem' inseguro o con recorrido de rutas rechazado: {stem!r}."
        )
    if stem.endswith("."):
        raise ValueError(f"El parámetro 'stem' no puede terminar en punto: {stem!r}.")
    if not _SAFE_STEM_RE.match(stem):
        raise ValueError(
            f"El parámetro 'stem' contiene caracteres no permitidos o excede 120 caracteres: {stem!r}. "
            "Use solo letras ASCII, dígitos, '.', '_' o '-'."
        )
    base_upper = stem.split(".", 1)[0].upper()
    if base_upper in _WINDOWS_RESERVED_NAMES:
        raise ValueError(f"El parámetro 'stem' utiliza un nombre reservado del sistema operativo: {stem!r}.")
    return stem


def resolve_report_paths(out_dir: str | Path, stem: str) -> ReportPaths:
    """Resuelve las rutas de salida JSON, Markdown y HTML verificando confinamiento en `out_dir`."""
    safe_stem = validate_report_stem(stem)
    target = Path(out_dir)
    if target.exists() and not target.is_dir():
        raise ValueError(f"La ruta de salida existe y no es un directorio: {target}")
    resolved_dir = target.resolve(strict=False)

    paths = ReportPaths(
        json_path=resolved_dir / f"{safe_stem}.json",
        md_path=resolved_dir / f"{safe_stem}.md",
        html_path=resolved_dir / f"{safe_stem}.html",
    )
    for p in paths:
        if p.resolve(strict=False).parent != resolved_dir:
            raise ValueError(f"Ruta de salida fuera del directorio permitido: {p}")
    return paths


def find_existing_report_files(paths: ReportPaths) -> list[Path]:
    return [p for p in paths if p.exists()]


def check_output_conflicts(paths: ReportPaths, *, overwrite: bool = False) -> list[Path]:
    """
    Comprueba si ya existen informes en el destino. Si `overwrite=False`, lanza FileExistsError
    para evitar sobrescrituras accidentales o confusión con informes previos obsoletos.
    """
    existing = find_existing_report_files(paths)
    if existing and not overwrite:
        names = ", ".join(p.name for p in existing)
        raise FileExistsError(
            f"Ya existen informes previos en '{paths.json_path.parent}': {names}. "
            "Para evitar sobrescribir evidencias o mezclar informes obsoletos, indique un '--stem' "
            "nuevo, use '--unique-stem' o autorice explícitamente '--overwrite'."
        )
    return existing


def make_unique_stem(out_dir: str | Path, base_stem: str) -> str:
    """Genera un nombre base único con marca temporal que no colisione con informes existentes."""
    safe_base = validate_report_stem(base_stem)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    # Mantener margen para sufijo y contador dentro del límite de 120 chars
    trimmed = safe_base[:95].rstrip(".")
    candidate = f"{trimmed}_{stamp}"
    paths = resolve_report_paths(out_dir, candidate)
    if not find_existing_report_files(paths):
        return candidate
    for idx in range(1, 1000):
        numbered = f"{trimmed}_{stamp}_{idx:02d}"
        if not find_existing_report_files(resolve_report_paths(out_dir, numbered)):
            return numbered
    raise FileExistsError(f"No se pudo asignar un stem único libre a partir de '{safe_base}' en '{out_dir}'.")


def _fmt_acl(acl: dict[str, Any]) -> str:
    return f"{acl.get('node')}[{acl.get('interface')}]/{acl.get('filter_name')}({acl.get('direction')})"


def render_markdown_report(report: dict[str, Any]) -> str:
    meta = report["metadata"]
    res = report["result"]
    summary = res["summary"]
    ref_comp = res["completeness"]["reference"]
    cand_comp = res["completeness"]["candidate"]
    diff = res["differential"]

    lines: list[str] = []
    lines.append(f"# Informe de Validación de Cambio — {res['policy_set_name']}")
    lines.append("")
    if res.get("policy_set_description"):
        lines.append(f"*{res['policy_set_description']}*")
        lines.append("")

    lines.append("## 1. Resumen Ejecutivo")
    lines.append(f"- **Snapshot referencia:** `{res['reference_snapshot']}` (Completo: `{ref_comp['complete']}`)")
    lines.append(f"- **Snapshot candidato:** `{res['candidate_snapshot']}` (Completo: `{cand_comp['complete']}`)")
    if "max_traces" in res:
        lines.append(f"- **Límite configurado de trazas (`max_traces`):** `{res['max_traces']}`")
    lines.append(f"- **Estado global:** **`{summary['overall_status']}`**")
    lines.append(f"- **Clasificación del cambio:** **`{summary['change_verdict']}`**")
    lines.append(
        f"- **Cumplimiento absoluto:** Referencia=`{summary.get('reference_compliance_status', 'N/A')}` | "
        f"Candidato=`{summary.get('candidate_compliance_status', 'N/A')}`"
    )
    if summary.get("change_impact_statement"):
        lines.append(f"- **Interpretación de impacto:** {summary['change_impact_statement']}")
    ref_counts = summary.get("reference_policy_status_counts")
    if ref_counts:
        lines.append(
            f"- **Conteo por política (referencia):** "
            f"PASS={ref_counts['PASS']} | FAIL={ref_counts['FAIL']} | UNKNOWN={ref_counts['UNKNOWN']}"
        )
    lines.append(
        f"- **Conteo por política (candidato):** "
        f"PASS={summary['policy_status_counts']['PASS']} | "
        f"FAIL={summary['policy_status_counts']['FAIL']} | "
        f"UNKNOWN={summary['policy_status_counts']['UNKNOWN']}"
    )
    lines.append(
        f"- **Desglose simultáneo de transiciones:** "
        f"regresiones=`{summary.get('new_regressions', [])}` | "
        f"correcciones=`{summary.get('remediated_policies', [])}` | "
        f"preexistentes=`{summary.get('preexisting_violations', [])}` | "
        f"indeterminadas=`{summary.get('indeterminate_comparisons', [])}`"
    )
    if summary.get("reference_unknown_policies") or summary.get("candidate_unknown_policies"):
        lines.append(
            f"- **Incertidumbres registradas:** "
            f"ref_unknown=`{summary.get('reference_unknown_policies', [])}` | "
            f"cand_unknown=`{summary.get('candidate_unknown_policies', [])}`"
        )
    lines.append(
        f"- **Diferencias funcionales observadas en alcance:** `{summary['has_functional_diff']}` "
        f"(consultas nativas=`{summary.get('native_differential_diff_detected')}`, "
        f"impacto en políticas=`{summary.get('policy_impact_detected')}`, "
        f"fuentes=`{summary.get('functional_diff_sources', [])}`)"
    )
    lines.append(f"- **SHA-256 determinista:** `{meta['deterministic_sha256']}`")
    input_fps = meta.get("input_fingerprints")
    if isinstance(input_fps, dict) and input_fps:
        lines.append(
            f"- **Huellas SHA-256 de entradas:** "
            f"ref=`{input_fps.get('reference_snapshot_sha256')}` ({input_fps.get('reference_file_count')} archivos) | "
            f"cand=`{input_fps.get('candidate_snapshot_sha256')}` ({input_fps.get('candidate_file_count')} archivos) | "
            f"política=`{input_fps.get('policy_config_sha256')}`"
        )
        if input_fps.get("reference_analyzed_files_sha256") or input_fps.get("candidate_analyzed_files_sha256"):
            lines.append(
                f"- **Huellas SHA-256 de archivos analizados por Batfish:** "
                f"ref=`{input_fps.get('reference_analyzed_files_sha256')}` ({input_fps.get('reference_analyzed_file_count')} archivos) | "
                f"cand=`{input_fps.get('candidate_analyzed_files_sha256')}` ({input_fps.get('candidate_analyzed_file_count')} archivos) | "
                f"integridad_staging=`{input_fps.get('staged_integrity_verified')}`"
            )
    versions = res.get("versions")
    if isinstance(versions, dict) and versions:
        bf_comp = versions.get("batfish_components") or {}
        bf_txt = bf_comp.get("Batfish", "N/A") if isinstance(bf_comp, dict) else str(bf_comp)
        lines.append(
            f"- **Versiones:** Python=`{versions.get('python')}` | "
            f"Pybatfish=`{versions.get('pybatfish')}` | Batfish=`{bf_txt}`"
        )
    lines.append("")

    lines.append("## 2. Completitud y Calidad de Parsing (Ambos Snapshots)")
    for label, comp in (("Referencia", ref_comp), ("Candidato", cand_comp)):
        bad_files = comp.get("bad_parse_files") or []
        lines.append(
            f"- **{label} (`{comp['snapshot']}`):** `complete={comp['complete']}` | "
            f"nodos faltantes=`{comp['missing_nodes']}` | "
            f"filtros faltantes=`{len(comp['missing_filters'])}` | "
            f"hosts desconectados=`{comp['disconnected_hosts']}` | "
            f"bad_parse_files=`{len(bad_files)}` | "
            f"parse warnings relevantes=`{comp['relevant_parse_warnings_count']}` | "
            f"initIssues=`{comp['init_issues_count']}` | "
            f"undefinedRefs=`{comp['undefined_references_count']}`"
        )
        for bf_item in bad_files:
            lines.append(
                f"  - `[BAD_PARSE_FILE]` `{bf_item.get('file')}`: "
                f"status=`{bf_item.get('status')}` (formato=`{bf_item.get('format')}`)"
            )
        for iss in comp.get("issues", []):
            lines.append(f"  - `[{iss['severity']}] {iss['code']}`: {iss['details']}")
    lines.append("")

    lines.append("## 3. Resultados por Política (PASS / FAIL / UNKNOWN)")
    lines.append(
        "| Política | Flujo | Esperado | Ref | Cand | Transición | Cobertura Cand (rec/disp) | Trazas Cand |"
    )
    lines.append("|---|---|---|---|---|---|---|---|")
    for p in res["policies"]:
        fs = p["flow_spec"]
        port_txt = f":{fs['dst_port']}" if fs["dst_port"] is not None else ""
        flow_txt = f"`{fs['start_location']}` ({fs['src_ip']} → {fs['dst_ip']} {fs['protocol']}{port_txt})"
        cand = p["candidate"]
        cand_disps = ", ".join(cand["dispositions"]) if cand["dispositions"] else "—"
        avail = cand.get("available_trace_count")
        avail_txt = str(avail) if avail is not None else "?"
        cov_txt = f"{cand.get('retrieved_trace_count', cand['trace_count'])}/{avail_txt} (`complete={cand.get('coverage_complete')}`)"
        lines.append(
            f"| `{p['id']}` | {flow_txt} | `{p['expected_action']}` | "
            f"`{p['reference']['status']}` | **`{cand['status']}`** | "
            f"`{p['change_classification']}` | {cov_txt} | `{cand_disps}` |"
        )
    lines.append("")

    lines.append("## 4. Evidencias Técnicas por Política")
    for p in res["policies"]:
        lines.append(f"### `{p['id']}` — {p['description']}")
        if p.get("deny_enforcement"):
            de = p["deny_enforcement"]
            acl_txt = _fmt_acl(de["expected_acl"]) if de.get("expected_acl") else "cualquier filtro"
            lines.append(f"- **Modo de bloqueo exigido:** `{de['deny_mode']}` (`{acl_txt}`)")
        lines.append(
            f"- **Identidad del flujo verificada:** "
            f"Ref=`{p['reference'].get('flow_identity_verified')}` | "
            f"Cand=`{p['candidate'].get('flow_identity_verified')}`"
        )
        lines.append(f"- **Referencia (`{p['reference']['status']}`):** {p['reference']['reason']}")
        lines.append(f"- **Candidato (`{p['candidate']['status']}`):** {p['candidate']['reason']}")
        cand_obs_acls = p["candidate"].get("observed_deny_filters") or []
        if cand_obs_acls:
            lines.append(
                "- **Filtros de bloqueo observados (candidato):** "
                + ", ".join(f"`{_fmt_acl(a)}`" for a in cand_obs_acls)
            )
        lines.append(
            f"- **Clasificación diferencial:** `{p['change_classification']}` "
            f"(filas `differentialReachability`: `{p['evidence']['differential_reachability_count']}`, "
            f"estado consulta: `{p['evidence'].get('differential_reachability_status', 'N/A')}`)"
        )
        if p["evidence"]["candidate_traces"]:
            lines.append("- **Trazas en candidato:**")
            for idx, tr in enumerate(p["evidence"]["candidate_traces"], start=1):
                first_line = tr.splitlines()[0] if tr else "—"
                lines.append(f"  - Traza {idx}: `{first_line}`")
        lines.append("")

    lines.append("## 5. Evidencias Diferenciales Globales (Consultas Nativas)")
    q_statuses = diff.get("query_statuses", {})
    if q_statuses:
        lines.append("### Estado de consultas diferenciales")
        for qname, qinfo in sorted(q_statuses.items()):
            lines.append(f"- **`{qname}` (`{qinfo['status']}`):** {qinfo.get('details', '')}")
        lines.append("")

    lines.append(
        f"- **`compareFilters` (`{diff['compare_filters']['status']}`):** "
        f"`{diff['compare_filters']['row_count']}` diferencia(s)"
    )
    for row in diff["compare_filters"]["rows"]:
        lines.append(
            f"  - `{row.get('Node')}` / `{row.get('Filter_Name')}`: "
            f"Ref(`{row.get('Reference_Line_Content')}`) → "
            f"Cand(`{row.get('Line_Content')}`, acción `{row.get('Line_Action')}`)"
        )
    routes_diff = diff["routes_differential"]
    routes_rows = routes_diff.get("rows") or []
    lines.append(
        f"- **`routes` diferencial (`{routes_diff.get('status', 'EXECUTED')}`):** "
        f"`{routes_diff['row_count']}` cambio(s) en RIB"
    )
    for rrow in routes_rows[:_MAX_MD_ROUTE_DIFF_ROWS]:
        lines.append(
            f"  - `{rrow.get('Node')}` [`{rrow.get('VRF')}`] `{rrow.get('Network')}` "
            f"(`{rrow.get('Entry_Presence')}`): "
            f"Ref(`{rrow.get('Reference_Protocol')}` / `{rrow.get('Reference_Next_Hop')}`) → "
            f"Cand(`{rrow.get('Snapshot_Protocol')}` / `{rrow.get('Snapshot_Next_Hop')}`)"
        )
    if len(routes_rows) > _MAX_MD_ROUTE_DIFF_ROWS:
        lines.append(
            f"  - *(... {len(routes_rows) - _MAX_MD_ROUTE_DIFF_ROWS} fila(s) adicional(es) disponibles en JSON/HTML)*"
        )
    iface_diff = diff["interface_properties_differential"]
    filter_attach_changes = iface_diff.get("filter_attachment_changes", [])
    lines.append(
        f"- **Cambios de filtros ACL en interfaces (`Incoming`/`Outgoing_Filter_Name`):** "
        f"`{len(filter_attach_changes)}` cambio(s)"
    )
    for fc in filter_attach_changes:
        lines.append(
            f"  - `{fc['interface']}` (`{fc['direction']}`): "
            f"`{fc['reference_filter']}` → `{fc['candidate_filter']}`"
        )
    func_iface_changes = iface_diff.get("functional_interface_changes", [])
    if func_iface_changes:
        lines.append(f"- **Otros cambios funcionales de interfaz:** `{len(func_iface_changes)}` cambio(s)")
        for fic in func_iface_changes:
            lines.append(
                f"  - `{fic['interface']}` (`{fic['property']}`): "
                f"`{fic['reference_value']}` → `{fic['candidate_value']}`"
            )
    lines.append(
        f"- **Cambios cosméticos de `Description` en interfaces:** "
        f"`{iface_diff['description_changed_interfaces']}`"
    )
    lines.append("")

    lines.append("## 6. Aviso Metodológico")
    lines.append(
        "> Este informe refleja exclusivamente **conectividad y filtrado modelados offline** "
        "dentro del alcance consultado en Batfish. No demuestra ausencia absoluta de impacto "
        "fuera de dicho alcance ni sustituye pruebas en plano físico, estado dinámico en tiempo "
        "real ni verificaciones de servicios de aplicación."
    )
    lines.append("")
    return "\n".join(lines)


@contextlib.contextmanager
def _acquire_stem_lock(target_dir: Path, safe_stem: str, *, overwrite: bool) -> Iterator[Path]:
    """
    Adquiere un archivo de bloqueo exclusivo mediante O_CREAT|O_EXCL (atómico a nivel de
    kernel en Windows NTFS y POSIX) para serializar escrituras concurrentes sobre el mismo stem.
    """
    lock_path = target_dir / f".{safe_stem}.nac.lock"
    deadline = time.monotonic() + (_LOCK_RETRY_SECONDS if overwrite else 0.0)
    acquired = False

    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, f"pid={os.getpid()} ts={time.time():.6f}\n".encode("ascii"))
                os.fsync(fd)
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            if not overwrite:
                raise FileExistsError(
                    f"Otro proceso está publicando simultáneamente informes para el stem '{safe_stem}' "
                    f"en '{target_dir}' (bloqueo activo: {lock_path.name}). Con overwrite=False se aborta "
                    "para evitar sobrescritura o mezcla concurrente."
                ) from None
            if time.monotonic() >= deadline:
                raise OSError(
                    f"No se pudo adquirir el bloqueo exclusivo '{lock_path.name}' para stem '{safe_stem}' "
                    f"en '{target_dir}' tras {_LOCK_RETRY_SECONDS:.1f}s."
                ) from None
            time.sleep(_LOCK_RETRY_STEP)

    try:
        yield lock_path
    finally:
        if acquired:
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass


def _write_staged_file(tmp_path: Path, content: str) -> None:
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())


def _backup_existing_file(src_path: Path, bak_path: Path) -> None:
    data = src_path.read_bytes()
    with open(bak_path, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _publish_exclusive_no_overwrite(tmp_path: Path, dest_path: Path) -> None:
    """
    Publica `tmp_path` en `dest_path` sin sobrescribir jamás un archivo preexistente:
    usa os.link (atómico, falla con FileExistsError si dest existe) con respaldo O_CREAT|O_EXCL
    únicamente si el sistema de archivos no soporta enlaces duros.
    """
    try:
        os.link(str(tmp_path), str(dest_path))
    except FileExistsError:
        raise
    except PermissionError:
        raise
    except OSError as exc:
        if exc.errno not in {errno.EXDEV, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", -1)}:
            raise
        data = tmp_path.read_bytes()
        fd = os.open(str(dest_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            try:
                dest_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise


def write_reports(
    report: dict[str, Any],
    out_dir: str | Path,
    stem: str = "validation_report",
    *,
    overwrite: bool = False,
) -> ReportPaths:
    """
    Publica de forma transaccional y mutuamente excluyente el trío de informes
    (JSON, Markdown y HTML autocontenido) dentro de `out_dir`:
    - H2: lockfile exclusivo por stem (`O_CREAT|O_EXCL`) + creación no sobrescribible
      (`os.link` / `O_CREAT|O_EXCL`) cuando `overwrite=False`.
    - H1: respaldo previo y rollback automático completo si falla cualquiera de las
      operaciones de publicación (evita mezcla silenciosa entre ejecuciones y archivos huérfanos).
    """
    paths = resolve_report_paths(out_dir, stem)
    safe_stem = paths.json_path.stem
    check_output_conflicts(paths, overwrite=overwrite)

    # Renderizamos completamente en memoria antes de adquirir bloqueo o tocar el disco
    json_content = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    md_content = render_markdown_report(report)
    html_content = render_html_report(report)

    target_dir = paths.json_path.parent
    target_dir.mkdir(parents=True, exist_ok=True)

    token = uuid.uuid4().hex[:8]
    payloads = (
        (paths.json_path, json_content),
        (paths.md_path, md_content),
        (paths.html_path, html_content),
    )

    with _acquire_stem_lock(target_dir, safe_stem, overwrite=overwrite):
        # Comprobación protegida bajo bloqueo exclusivo
        check_output_conflicts(paths, overwrite=overwrite)

        staged: list[tuple[Path, Path]] = []
        backups: dict[Path, Path | None] = {}
        committed: list[Path] = []

        try:
            for dest, content in payloads:
                tmp = target_dir / f".{dest.name}.{os.getpid()}.{token}.tmp"
                _write_staged_file(tmp, content)
                staged.append((tmp, dest))

            if not overwrite:
                for tmp, dest in staged:
                    _publish_exclusive_no_overwrite(tmp, dest)
                    committed.append(dest)
            else:
                for _, dest in staged:
                    if dest.exists():
                        bak = target_dir / f".{dest.name}.{os.getpid()}.{token}.bak"
                        _backup_existing_file(dest, bak)
                        backups[dest] = bak
                    else:
                        backups[dest] = None

                for tmp, dest in staged:
                    os.replace(tmp, dest)
                    committed.append(dest)
        except Exception as orig_exc:
            rollback_errors: list[str] = []
            for dest in reversed(committed):
                bak = backups.get(dest)
                try:
                    if bak is not None and bak.exists():
                        os.replace(bak, dest)
                    else:
                        dest.unlink(missing_ok=True)
                except OSError as rb_exc:
                    rollback_errors.append(f"{dest.name}: {rb_exc}")

            for tmp, _ in staged:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
            for bak in backups.values():
                if bak is not None:
                    try:
                        bak.unlink(missing_ok=True)
                    except OSError:
                        pass

            if rollback_errors:
                raise OSError(
                    f"Fallo de publicación ({orig_exc}) y error parcial en rollback ({'; '.join(rollback_errors)})."
                ) from orig_exc
            raise
        else:
            # Limpieza de temporales (en modo os.link aún existen los .tmp) y backups tras commit íntegro
            for tmp, _ in staged:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
            for bak in backups.values():
                if bak is not None:
                    try:
                        bak.unlink(missing_ok=True)
                    except OSError:
                        pass

    return paths
