"""Deterministic `nac_validator explain` subcommand (v0.2.0 candidate).

Security & governance guarantees:
- Read-only over existing nac_validator JSON reports with SHA-256
  `metadata.deterministic_sha256` and cross-field integrity/consistency checks
  (note: SHA-256 verifies integrity and consistency, not cryptographic authenticity).
- Exclusively deterministic verified-template synthesis (zero generative backends,
  zero network sockets, zero GPU usage, zero external APIs, 0 EUR, 100 % reproducible).
- Never mutates verdicts or auto-authorizes network changes.
- Exit codes:
    0 = Deterministic explanation generated cleanly (immutable verdict preserved)
    1 = Input/schema/integrity error (missing file, invalid JSON, hash/consistency mismatch)
    4 = Unexpected operational error
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .engine import CopilotEngine
from .evidence_store import EvidenceStore, ReportIntegrityError, ReportSchemaError
from .synthesizer import DeterministicGroundedAdapter

EXIT_EXPLAIN_OK = 0
EXIT_INPUT_ERROR = 1
EXIT_OPERATIONAL_ERROR = 4


def build_explain_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nac_validator explain",
        description=(
            "Explica de forma determinista y auditable un informe JSON generado por nac_validator "
            "(solo lectura, exclusivamente determinista, sin backends generativos, 0 GPU, 0 red)."
        ),
    )
    parser.add_argument(
        "--report",
        required=True,
        help="Ruta al informe JSON generado por nac_validator (solo lectura con verificación de integridad SHA-256).",
    )
    parser.add_argument(
        "--question",
        default=None,
        help="Pregunta técnica en español o inglés. Si se omite, genera el resumen ejecutivo.",
    )
    parser.add_argument(
        "--format",
        choices=["markdown", "json"],
        default="markdown",
        help="Formato de salida: markdown (por defecto) o json.",
    )
    parser.add_argument(
        "--lang",
        choices=["auto", "es", "en"],
        default="auto",
        help="Idioma de las plantillas verificadas: auto (detecta ES/EN), es o en.",
    )
    return parser


def run_explain_cli(argv: Optional[List[str]] = None) -> int:
    parser = build_explain_parser()
    args = parser.parse_args(argv)

    try:
        store = EvidenceStore.from_json_file(Path(args.report), verify_deterministic_hash=True)
    except (FileNotFoundError, ReportIntegrityError, ReportSchemaError) as exc:
        print(f"[ERROR DE ENTRADA / INTEGRIDAD] {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR OPERATIVO] Error inesperado cargando el informe: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL_ERROR

    try:
        engine = CopilotEngine(store=store, adapter=DeterministicGroundedAdapter())
        resp = engine.ask(args.question or "", lang=args.lang)
        if args.format == "json":
            print(json.dumps(resp.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(resp.to_markdown())
        return EXIT_EXPLAIN_OK
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR OPERATIVO] Error inesperado en explain: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL_ERROR
