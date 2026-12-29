"""
Suite de pruebas de integración end-to-end para NAC-0003 contra Batfish en 127.0.0.1.

Valida:
- Los 6 escenarios de regresión de G2/G3 (con policy JSON externa)
- Validación de completitud en el snapshot de referencia
- Sensibilidad a políticas (mismos snapshots, distinta política JSON -> distinto veredicto)
- Nueva topología sintética de 4 routers con ECMP (gw-hq, core-a, core-b, gw-branch):
  * Baseline ECMP multitrazas (2 trazas por flujo)
  * Cambio puro de routing OSPF (routes diff > 0, compareFilters == 0, NO_ROUTE en deny -> UNKNOWN)
  * Fallo parcial ECMP (1 traza ACCEPTED + 1 DENIED_IN -> FAIL)
  * Advertencia de parsing relevante (parseWarning -> UNKNOWN)
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from pybatfish.client.session import Session

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from nac_validator.engine import validate_change
from nac_validator.models import load_validation_config
from nac_validator.reporting import write_reports

TOPO_G2G3 = BASE_DIR / "topologies" / "g2g3_regression"
TOPO_BRANCH = BASE_DIR / "topologies" / "branch_ecmp"
POL_G2G3_STD = BASE_DIR / "policies" / "g2g3_standard.json"
POL_G2G3_ALT = BASE_DIR / "policies" / "g2g3_alternate_allow_telnet.json"
POL_BRANCH = BASE_DIR / "policies" / "branch_ecmp_policy.json"
RESULTS_DIR = BASE_DIR / "results"


def policy_by_id(report: dict[str, Any], pid: str) -> dict[str, Any]:
    for p in report["result"]["policies"]:
        if p["id"] == pid:
            return p
    raise KeyError(f"Política {pid} no encontrada en el informe.")


def run_suite(host: str = "127.0.0.1") -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    session = Session(host=host)

    cfg_std = load_validation_config(POL_G2G3_STD)
    cfg_alt = load_validation_config(POL_G2G3_ALT)
    cfg_branch = load_validation_config(POL_BRANCH)

    cases = [
        # --- 6 escenarios de regresión G2/G3 ---
        ("01_reg_s1_baseline", TOPO_G2G3 / "s1_baseline", TOPO_G2G3 / "s1_baseline", cfg_std, "nac0003_reg"),
        ("02_reg_s2_cambio_sin_impacto", TOPO_G2G3 / "s1_baseline", TOPO_G2G3 / "s2_cambio_sin_impacto", cfg_std, "nac0003_reg"),
        ("03_reg_s3_perdida_conectividad", TOPO_G2G3 / "s1_baseline", TOPO_G2G3 / "s3_perdida_conectividad", cfg_std, "nac0003_reg"),
        ("04_reg_s4_vulneracion_seguridad", TOPO_G2G3 / "s1_baseline", TOPO_G2G3 / "s4_vulneracion_seguridad", cfg_std, "nac0003_reg"),
        ("05_reg_s5_violacion_preexistente", TOPO_G2G3 / "s5_preexistente_ref", TOPO_G2G3 / "s5_preexistente_cand", cfg_std, "nac0003_reg"),
        ("06_reg_s6_candidato_incompleto", TOPO_G2G3 / "s1_baseline", TOPO_G2G3 / "s6_informacion_incompleta", cfg_std, "nac0003_reg"),
        # --- Validación de completitud en referencia ---
        ("07_reg_s6_referencia_incompleta", TOPO_G2G3 / "s6_informacion_incompleta", TOPO_G2G3 / "s1_baseline", cfg_std, "nac0003_reg"),
        # --- Prueba de sensibilidad a políticas (mismos snapshots que caso 04, distinta política JSON) ---
        ("08_sensibilidad_politica_alt", TOPO_G2G3 / "s1_baseline", TOPO_G2G3 / "s4_vulneracion_seguridad", cfg_alt, "nac0003_reg"),
        # --- Nueva topología sintética de 4 routers con ECMP y cambio de routing ---
        ("09_branch_ecmp_baseline", TOPO_BRANCH / "ref_ecmp_ok", TOPO_BRANCH / "ref_ecmp_ok", cfg_branch, "nac0003_branch"),
        ("10_branch_cambio_routing_ospf", TOPO_BRANCH / "ref_ecmp_ok", TOPO_BRANCH / "cand_routing_break", cfg_branch, "nac0003_branch"),
        ("11_branch_ecmp_fallo_parcial", TOPO_BRANCH / "ref_ecmp_ok", TOPO_BRANCH / "cand_ecmp_partial_block", cfg_branch, "nac0003_branch"),
        ("12_branch_parse_warning", TOPO_BRANCH / "ref_ecmp_ok", TOPO_BRANCH / "cand_parse_warning", cfg_branch, "nac0003_branch"),
    ]

    reports: dict[str, dict[str, Any]] = {}
    summary_rows: list[dict[str, Any]] = []

    print("=== NAC-0003 SUITE DE INTEGRACIÓN END-TO-END ===")
    for cid, ref_dir, cand_dir, cfg, net in cases:
        rep = validate_change(
            reference_dir=ref_dir,
            candidate_dir=cand_dir,
            config=cfg,
            batfish_host=host,
            network_name=net,
            session=session,
        )
        write_reports(rep, RESULTS_DIR, stem=cid, overwrite=True)
        reports[cid] = rep
        s = rep["result"]["summary"]
        print(
            f"  - {cid:34s} | status={s['overall_status']:7s} | "
            f"verdict={s['change_verdict']:29s} | "
            f"P/F/U={s['policy_status_counts']['PASS']}/{s['policy_status_counts']['FAIL']}/{s['policy_status_counts']['UNKNOWN']}"
        )
        summary_rows.append(
            {
                "case_id": cid,
                "policy_set": cfg.name,
                "reference": ref_dir.name,
                "candidate": cand_dir.name,
                "overall_status": s["overall_status"],
                "change_verdict": s["change_verdict"],
                "policy_status_counts": s["policy_status_counts"],
                "deterministic_sha256": rep["metadata"]["deterministic_sha256"],
            }
        )

    # --- Aserciones estrictas de regresión y nuevas capacidades ---
    # 01 & 02 (R6: se evita afirmar ausencia absoluta de impacto; veredicto honesto PASS_NO_OBSERVED_DIFF_IN_SCOPE)
    assert reports["01_reg_s1_baseline"]["result"]["summary"]["overall_status"] == "PASS"
    assert reports["02_reg_s2_cambio_sin_impacto"]["result"]["summary"]["change_verdict"] == "PASS_NO_OBSERVED_DIFF_IN_SCOPE"
    assert reports["02_reg_s2_cambio_sin_impacto"]["result"]["summary"]["has_functional_diff"] is False
    assert reports["02_reg_s2_cambio_sin_impacto"]["result"]["differential"]["interface_properties_differential"]["description_changed_interfaces"] == ["r2-core[GigabitEthernet0/1]"]

    # 03: Regresión de conectividad HTTPS
    r03 = reports["03_reg_s3_perdida_conectividad"]
    assert r03["result"]["summary"]["change_verdict"] == "FAIL_NEW_REGRESSION"
    assert policy_by_id(r03, "P1_HTTPS_ALLOW")["candidate"]["status"] == "FAIL"
    assert policy_by_id(r03, "P1_HTTPS_ALLOW")["change_classification"] == "NEW_REGRESSION"
    assert r03["result"]["differential"]["compare_filters"]["row_count"] == 1
    assert r03["result"]["differential"]["routes_differential"]["row_count"] == 0

    # 04: Regresión de seguridad Telnet
    r04 = reports["04_reg_s4_vulneracion_seguridad"]
    assert r04["result"]["summary"]["change_verdict"] == "FAIL_NEW_REGRESSION"
    assert policy_by_id(r04, "P2_TELNET_DENY")["candidate"]["status"] == "FAIL"
    assert policy_by_id(r04, "P2_TELNET_DENY")["change_classification"] == "NEW_REGRESSION"

    # 05: Violación preexistente (distinguida de regresión nueva)
    r05 = reports["05_reg_s5_violacion_preexistente"]
    assert r05["result"]["summary"]["change_verdict"] == "FAIL_PREEXISTING_VIOLATION"
    assert policy_by_id(r05, "P2_TELNET_DENY")["change_classification"] == "PREEXISTING_VIOLATION"
    assert r05["result"]["summary"]["has_functional_diff"] is False

    # 06: Candidato incompleto -> UNKNOWN
    r06 = reports["06_reg_s6_candidato_incompleto"]
    assert r06["result"]["summary"]["overall_status"] == "UNKNOWN"
    assert r06["result"]["summary"]["change_verdict"] == "UNKNOWN_INCOMPLETE_CANDIDATE"
    assert r06["result"]["completeness"]["candidate"]["missing_nodes"] == ["r3-app"]

    # 07: Referencia incompleta -> UNKNOWN (validación de completitud en AMBOS snapshots)
    r07 = reports["07_reg_s6_referencia_incompleta"]
    assert r07["result"]["summary"]["overall_status"] == "UNKNOWN"
    assert r07["result"]["summary"]["change_verdict"] == "UNKNOWN_INCOMPLETE_REFERENCE"
    assert r07["result"]["completeness"]["reference"]["complete"] is False
    assert r07["result"]["completeness"]["candidate"]["complete"] is True

    # 08: Sensibilidad a políticas (mismos snapshots que 04, pero política alternativa -> PASS_REMEDIATED!)
    r08 = reports["08_sensibilidad_politica_alt"]
    assert r08["result"]["summary"]["overall_status"] == "PASS"
    assert r08["result"]["summary"]["change_verdict"] == "PASS_REMEDIATED"
    assert policy_by_id(r08, "P2_TELNET_LEGACY_ALLOW")["reference"]["status"] == "FAIL"
    assert policy_by_id(r08, "P2_TELNET_LEGACY_ALLOW")["candidate"]["status"] == "PASS"
    assert policy_by_id(r08, "P2_TELNET_LEGACY_ALLOW")["change_classification"] == "REMEDIATED"

    # 09: Nueva topología 4 routers ECMP (2 trazas por flujo, todas consistentes)
    r09 = reports["09_branch_ecmp_baseline"]
    assert r09["result"]["summary"]["overall_status"] == "PASS"
    for pid in ("B1_SSH_ALLOW", "B2_HTTP_ALLOW", "B3_RDP_DENY"):
        assert policy_by_id(r09, pid)["candidate"]["trace_count"] == 2
        assert policy_by_id(r09, pid)["candidate"]["status"] == "PASS"

    # 10: Cambio puro de routing OSPF -> routes diff > 0, compareFilters == 0, y B3_RDP_DENY con NO_ROUTE -> UNKNOWN!
    r10 = reports["10_branch_cambio_routing_ospf"]
    assert r10["result"]["summary"]["overall_status"] == "FAIL"
    assert r10["result"]["summary"]["change_verdict"] == "FAIL_NEW_REGRESSION"
    assert r10["result"]["differential"]["routes_differential"]["row_count"] > 0
    assert r10["result"]["differential"]["compare_filters"]["row_count"] == 0
    assert policy_by_id(r10, "B1_SSH_ALLOW")["candidate"]["status"] == "FAIL"
    assert policy_by_id(r10, "B2_HTTP_ALLOW")["candidate"]["status"] == "FAIL"
    assert policy_by_id(r10, "B3_RDP_DENY")["candidate"]["status"] == "UNKNOWN"
    assert policy_by_id(r10, "B3_RDP_DENY")["candidate"]["dispositions"] == ["NO_ROUTE"]

    # 11: Fallo parcial ECMP -> 2 trazas (['ACCEPTED', 'DENIED_IN']) en B2_HTTP_ALLOW -> FAIL
    r11 = reports["11_branch_ecmp_fallo_parcial"]
    assert r11["result"]["summary"]["overall_status"] == "FAIL"
    assert r11["result"]["summary"]["change_verdict"] == "FAIL_NEW_REGRESSION"
    b2 = policy_by_id(r11, "B2_HTTP_ALLOW")
    assert b2["candidate"]["trace_count"] == 2
    assert b2["candidate"]["dispositions"] == ["ACCEPTED", "DENIED_IN"]
    assert b2["candidate"]["status"] == "FAIL"
    assert policy_by_id(r11, "B1_SSH_ALLOW")["candidate"]["status"] == "PASS"
    assert policy_by_id(r11, "B3_RDP_DENY")["candidate"]["status"] == "PASS"

    # 12: Advertencia de parsing relevante -> UNKNOWN_INCOMPLETE_CANDIDATE
    r12 = reports["12_branch_parse_warning"]
    assert r12["result"]["summary"]["overall_status"] == "UNKNOWN"
    assert r12["result"]["summary"]["change_verdict"] == "UNKNOWN_INCOMPLETE_CANDIDATE"
    assert r12["result"]["completeness"]["candidate"]["relevant_parse_warnings_count"] >= 1

    # --- Prueba de humo de la interfaz CLI reutilizable ---
    cli_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "nac_validator",
            "--reference",
            str(TOPO_BRANCH / "ref_ecmp_ok"),
            "--candidate",
            str(TOPO_BRANCH / "cand_ecmp_partial_block"),
            "--policy",
            str(POL_BRANCH),
            "--out-dir",
            str(RESULTS_DIR),
            "--stem",
            "cli_smoke_branch_ecmp_partial",
            "--overwrite",
            "--host",
            host,
        ],
        cwd=str(BASE_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode == 2, f"CLI debía devolver 2 en FAIL, devolvió {cli_proc.returncode}: {cli_proc.stderr}"
    assert (RESULTS_DIR / "cli_smoke_branch_ecmp_partial.json").exists()
    assert (RESULTS_DIR / "cli_smoke_branch_ecmp_partial.md").exists()
    assert (RESULTS_DIR / "cli_smoke_branch_ecmp_partial.html").exists()

    summary_out = {
        "mission": "NAC-0003",
        "total_cases": len(summary_rows),
        "all_integration_assertions_passed": True,
        "cli_smoke_exit_code": cli_proc.returncode,
        "cases": summary_rows,
    }
    (RESULTS_DIR / "integration_suite_summary.json").write_text(
        json.dumps(summary_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"\nTODAS LAS ASERCIONES DE INTEGRACIÓN ({len(summary_rows)} escenarios + CLI) APROBADAS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_suite())
