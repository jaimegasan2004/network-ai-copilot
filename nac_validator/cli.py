"""
Interfaz de línea de comandos (CLI) del motor reutilizable nac_validator.

Correcciones acumuladas:
- R1/R2 (NAC-MVP-M02): validación temprana con código de salida 1 y etiquetas opcionales.
- R3 (NAC-MVP-M03): parámetro opcional --max-traces acotado (1..1024).
- M05 (NAC-MVP-M05):
  * Generación integrada de JSON, Markdown y HTML autocontenido en el mismo flujo.
  * Protección contra sobrescritura accidental (`--overwrite` opt-in, `--unique-stem`)
    y bloqueo de path traversal / nombres de archivo maliciosos en `--stem`.
  * Restricción estricta de `--host` al entorno local autorizado (127.0.0.1, localhost, ::1).
  * Códigos de salida diferenciados:
      0 = PASS (validación completada, veredicto global PASS)
      1 = Error de entrada, validación de política o ruta/sobrescritura insegura
      2 = FAIL (validación completada, incumplimiento demostrado)
      3 = UNKNOWN (validación completada, incertidumbre o referencia/candidato indeterminado)
      4 = Fallo operativo (servicio Batfish no disponible, timeout o error de E/S)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .engine import BatfishOperationalError, validate_batfish_host, validate_change
from .models import MAX_MAX_TRACES, MIN_MAX_TRACES, load_validation_config, validate_max_traces
from .reporting import (
    check_output_conflicts,
    find_existing_report_files,
    make_unique_stem,
    resolve_report_paths,
    validate_report_stem,
    write_reports,
)

EXIT_PASS = 0
EXIT_INPUT_ERROR = 1
EXIT_FAIL = 2
EXIT_UNKNOWN = 3
EXIT_OPERATIONAL_ERROR = 4


def _warn_if_stale_files(preexisting: list[Path]) -> None:
    if preexisting:
        names = ", ".join(str(p) for p in preexisting)
        print(
            f"[AVISO - INFORMES OBSOLETOS] La ejecución falló antes de generar nuevos informes. "
            f"Los archivos previos en destino NO se han actualizado y corresponden a una ejecución anterior: {names}",
            file=sys.stderr,
        )


def main(argv: list[str] | None = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if effective_argv and effective_argv[0] == "explain":
        from .copilot.cli_explain import run_explain_cli

        return run_explain_cli(effective_argv[1:])

    parser = argparse.ArgumentParser(
        prog="nac_validator",
        description=(
            "Validador diferencial offline de cambios de red (Batfish + Pybatfish). "
            "Genera informes JSON, Markdown y HTML autocontenido en el mismo flujo."
        ),
        epilog=(
            "Códigos de salida: 0=PASS | 2=FAIL | 3=UNKNOWN | "
            "1=Error de entrada/configuración/salida | 4=Fallo operativo (Batfish/E/S)."
        ),
    )
    parser.add_argument("--reference", required=True, help="Directorio del snapshot de referencia.")
    parser.add_argument("--candidate", required=True, help="Directorio del snapshot candidato.")
    parser.add_argument("--policy", required=True, help="Archivo JSON de inventario y políticas.")
    parser.add_argument("--out-dir", required=True, help="Directorio donde escribir JSON, Markdown y HTML.")
    parser.add_argument("--stem", default="validation_report", help="Nombre base seguro de los informes.")
    parser.add_argument(
        "--overwrite",
        action="store_true",
        default=False,
        help="Autoriza sobrescribir informes previos con el mismo --stem.",
    )
    parser.add_argument(
        "--unique-stem",
        action="store_true",
        default=False,
        help="Añade una marca temporal al --stem para evitar colisiones con informes previos.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host local autorizado de Batfish (127.0.0.1, localhost o ::1; por defecto 127.0.0.1).",
    )
    parser.add_argument("--network", default="nac_0003_cli", help="Nombre lógico de red en Batfish.")
    parser.add_argument("--reference-name", default=None, help="Etiqueta descriptiva opcional para referencia.")
    parser.add_argument("--candidate-name", default=None, help="Etiqueta descriptiva opcional para candidato.")
    parser.add_argument(
        "--max-traces",
        type=int,
        default=None,
        help=f"Límite máximo acotado de trazas por flujo ({MIN_MAX_TRACES}..{MAX_MAX_TRACES}).",
    )
    args = parser.parse_args(argv)

    preexisting_files: list[Path] = []
    try:
        if args.overwrite and args.unique_stem:
            raise ValueError("No se pueden combinar '--overwrite' y '--unique-stem' simultáneamente.")

        normalized_host = validate_batfish_host(args.host)
        safe_stem = validate_report_stem(args.stem)
        effective_stem = make_unique_stem(args.out_dir, safe_stem) if args.unique_stem else safe_stem
        planned_paths = resolve_report_paths(args.out_dir, effective_stem)
        preexisting_files = check_output_conflicts(planned_paths, overwrite=args.overwrite)

        ref_dir = Path(args.reference)
        cand_dir = Path(args.candidate)
        if not ref_dir.is_dir():
            raise FileNotFoundError(f"Directorio de snapshot de referencia no encontrado: {ref_dir}")
        if not cand_dir.is_dir():
            raise FileNotFoundError(f"Directorio de snapshot candidato no encontrado: {cand_dir}")

        max_traces_override = (
            validate_max_traces(args.max_traces, "--max-traces") if args.max_traces is not None else None
        )
        config = load_validation_config(args.policy)
    except (ValueError, FileNotFoundError, FileExistsError) as exc:
        print(f"[ERROR DE ENTRADA] {exc}", file=sys.stderr)
        _warn_if_stale_files(preexisting_files)
        return EXIT_INPUT_ERROR

    try:
        report = validate_change(
            reference_dir=ref_dir,
            candidate_dir=cand_dir,
            config=config,
            batfish_host=normalized_host,
            network_name=args.network,
            reference_name=args.reference_name,
            candidate_name=args.candidate_name,
            max_traces=max_traces_override,
        )
    except (ValueError, FileNotFoundError) as exc:
        print(f"[ERROR DE ENTRADA] {exc}", file=sys.stderr)
        _warn_if_stale_files(preexisting_files)
        return EXIT_INPUT_ERROR
    except BatfishOperationalError as exc:
        print(
            f"[ERROR OPERATIVO] {exc} "
            "(Comprueba que Docker Desktop y el contenedor local de Batfish están activos en 127.0.0.1:9996-9997).",
            file=sys.stderr,
        )
        _warn_if_stale_files(preexisting_files)
        return EXIT_OPERATIONAL_ERROR
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR OPERATIVO] Error inesperado durante la validación: {type(exc).__name__}: {exc}", file=sys.stderr)
        _warn_if_stale_files(preexisting_files)
        return EXIT_OPERATIONAL_ERROR

    try:
        paths = write_reports(report, args.out_dir, stem=effective_stem, overwrite=args.overwrite)
    except FileExistsError as exc:
        print(f"[ERROR DE ENTRADA] {exc}", file=sys.stderr)
        _warn_if_stale_files(find_existing_report_files(planned_paths))
        return EXIT_INPUT_ERROR
    except OSError as exc:
        print(f"[ERROR OPERATIVO] Error al escribir los informes en '{args.out_dir}': {exc}", file=sys.stderr)
        _warn_if_stale_files(preexisting_files)
        return EXIT_OPERATIONAL_ERROR

    summary = report["result"]["summary"]
    status = summary["overall_status"]
    print(
        f"[{status}] {summary['change_verdict']} | "
        f"PASS={summary['policy_status_counts']['PASS']} "
        f"FAIL={summary['policy_status_counts']['FAIL']} "
        f"UNKNOWN={summary['policy_status_counts']['UNKNOWN']}"
    )
    print(f"JSON: {paths.json_path.name} | Markdown: {paths.md_path.name} | HTML: {paths.html_path.name}")

    if status == "PASS":
        return EXIT_PASS
    if status == "FAIL":
        return EXIT_FAIL
    return EXIT_UNKNOWN


if __name__ == "__main__":
    raise SystemExit(main())
