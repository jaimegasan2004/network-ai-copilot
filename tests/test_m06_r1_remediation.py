"""
NAC-MVP-M06-R1 — Pruebas de regresión específicas para los hallazgos H1–H5
confirmados en la auditoría independiente M06:
- H1: coherencia transaccional y rollback ante fallo en la 2.ª/3.ª operación de publicación
      (overwrite=True sin mezcla entre ejecuciones; overwrite=False sin archivos huérfanos).
- H2: exclusión concurrente efectiva mediante lockfile O_CREAT|O_EXCL y publicación no
      sobrescribible (os.link) con dos procesos reales en paralelo y overwrite=False.
- H3: congelación inmutable de snapshots (staging privado) antes de calcular huellas e
      invocar Batfish, verificación post-carga con aborto ante alteración y huella de
      archivos analizados (fileParseStatus).
- H4: paridad de `bad_parse_files` en JSON, Markdown y DOM HTML incluso con fail_on_parse_errors=False.
- H5: detalle de filas `routes_differential` en Markdown y estilo `badge-fail` para severidad `CRITICAL` en HTML.
"""

from __future__ import annotations

import json
import multiprocessing
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from nac_validator.engine import BatfishOperationalError, compute_directory_fingerprint, validate_change
from nac_validator.html_report import render_html_report
from nac_validator.models import CompletenessRules, InventorySpec, PolicySpec, ValidationConfig
from nac_validator.reporting import render_markdown_report, write_reports


def _sample_rep(label: str, status: str, sha: str) -> dict[str, Any]:
    return {
        "metadata": {
            "engine": "nac_validator",
            "engine_version": "0.2.0",
            "batfish_host": "127.0.0.1",
            "deterministic_sha256": sha,
            "input_fingerprints": {
                "reference_snapshot_sha256": "aa" * 32,
                "reference_file_count": 2,
                "reference_analyzed_files_sha256": "11" * 32,
                "reference_analyzed_file_count": 2,
                "candidate_snapshot_sha256": "bb" * 32,
                "candidate_file_count": 2,
                "candidate_analyzed_files_sha256": "22" * 32,
                "candidate_analyzed_file_count": 2,
                "policy_config_sha256": "cc" * 32,
                "staged_integrity_verified": True,
            },
        },
        "result": {
            "policy_set_name": label,
            "policy_set_description": f"Run {label}",
            "max_traces": 256,
            "reference_snapshot": "ref",
            "candidate_snapshot": "cand",
            "versions": {"python": "3.14.1", "pybatfish": "2026.9.17.3748", "pandas": "3.1.2", "batfish_components": {"Batfish": "2026.08.27.3685"}},
            "summary": {
                "overall_status": status,
                "change_verdict": f"{status}_VERDICT_{label}",
                "candidate_compliance_status": status,
                "reference_compliance_status": "PASS",
                "change_impact_statement": f"Impact for {label}",
                "policy_status_counts": {"PASS": 1 if status == "PASS" else 0, "FAIL": 1 if status == "FAIL" else 0, "UNKNOWN": 0},
                "reference_policy_status_counts": {"PASS": 1, "FAIL": 0, "UNKNOWN": 0},
                "reference_complete": True,
                "candidate_complete": True,
                "has_uncertainties": False,
                "has_functional_diff": status != "PASS",
                "native_differential_diff_detected": False,
                "policy_impact_detected": status != "PASS",
                "functional_diff_sources": [],
                "failed_differential_queries": [],
                "incomplete_or_skipped_differential_queries": [],
                "new_regressions": ["P1"] if status == "FAIL" else [],
                "preexisting_violations": [],
                "remediated_policies": [],
                "unchanged_compliant": ["P1"] if status == "PASS" else [],
                "unknown_policies": [],
                "candidate_unknown_policies": [],
                "reference_unknown_policies": [],
                "indeterminate_comparisons": [],
            },
            "completeness": {
                "reference": {
                    "snapshot": "ref",
                    "complete": False,
                    "present_nodes": ["r1"],
                    "missing_nodes": ["r9"],
                    "missing_filters": [],
                    "disconnected_hosts": [],
                    "bad_parse_files": [{"file": "configs/edge-dc.cfg", "status": "PARTIALLY_UNRECOGNIZED", "format": "CISCO_IOS"}],
                    "relevant_parse_warnings_count": 0,
                    "init_issues_count": 0,
                    "undefined_references_count": 0,
                    "issues": [{"code": "MISSING_REQUIRED_NODES", "severity": "CRITICAL", "details": "Falta r9"}],
                },
                "candidate": {
                    "snapshot": "cand",
                    "complete": True,
                    "present_nodes": ["r1"],
                    "missing_nodes": [],
                    "missing_filters": [],
                    "disconnected_hosts": [],
                    "bad_parse_files": [{"file": "configs/edge-dc.cfg", "status": "PARTIALLY_UNRECOGNIZED", "format": "CISCO_IOS"}],
                    "relevant_parse_warnings_count": 0,
                    "init_issues_count": 0,
                    "undefined_references_count": 0,
                    "issues": [],
                },
            },
            "snapshot_metrics": {"reference": {}, "candidate": {}},
            "policies": [],
            "differential": {
                "query_statuses": {},
                "compare_filters": {"status": "EXECUTED", "scope": "ALL", "details": "ok", "row_count": 0, "rows": []},
                "routes_differential": {
                    "status": "EXECUTED",
                    "details": "ok",
                    "row_count": 1,
                    "rows": [
                        {
                            "Node": "edge-campus",
                            "VRF": "default",
                            "Network": "10.60.20.0/24",
                            "Entry_Presence": "Only in Snapshot",
                            "Reference_Protocol": None,
                            "Reference_Next_Hop": None,
                            "Snapshot_Protocol": "ospf",
                            "Snapshot_Next_Hop": "10.200.1.2",
                        }
                    ],
                },
                "interface_properties_differential": {
                    "status": "EXECUTED",
                    "details": "ok",
                    "row_count": 0,
                    "filter_attachment_changes": [],
                    "functional_interface_changes": [],
                    "description_changed_interfaces": [],
                },
            },
        },
    }


def _mp_worker(out_dir_str: str, stem: str, label: str, status: str, sha: str, barrier: Any, q: Any) -> None:
    sys.path.insert(0, str(BASE_DIR))
    from nac_validator.reporting import write_reports as _wr

    rep = _sample_rep(label, status, sha)
    barrier.wait()
    try:
        _wr(rep, out_dir_str, stem=stem, overwrite=False)
        q.put((label, "SUCCESS"))
    except Exception as exc:  # noqa: BLE001
        q.put((label, type(exc).__name__))


class _FakeAns:
    def __init__(self, df: pd.DataFrame) -> None:
        self._df = df

    def frame(self) -> pd.DataFrame:
        return self._df


class _FakeQ:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def answer(self, **kwargs: Any) -> _FakeAns:
        return _FakeAns(self._fn(**kwargs))


class _StageAwareFakeSession:
    """Mock de Session para probar H3 (congelación de staging y detección de alteración)."""

    def __init__(self, *, mutate_source_on_ref: Path | None = None, tamper_staged_on_cand: bool = False) -> None:
        self._mutate_source_on_ref = mutate_source_on_ref
        self._tamper_staged_on_cand = tamper_staged_on_cand
        self.recorded_cfg_content_on_cand: str | None = None
        self.q = self._build_q()

    def get_component_versions(self) -> dict[str, str]:
        return {"Batfish": "mock", "api_version": "0.0.0"}

    def set_network(self, name: str) -> None:
        self._net = name

    def delete_network(self, name: str) -> None:
        pass

    def init_snapshot(self, path: str, name: str, overwrite: bool = False) -> str:
        p = Path(path)
        if name.startswith("ref__") and self._mutate_source_on_ref is not None:
            # Mutar el directorio ORIGEN (NO el staged) durante la carga de referencia
            (self._mutate_source_on_ref / "configs" / "r1.cfg").write_text("hostname r1\n! MUTATED_SOURCE\n", encoding="utf-8")
        if name.startswith("cand__"):
            cfg_file = p / "configs" / "r1.cfg"
            if cfg_file.exists():
                self.recorded_cfg_content_on_cand = cfg_file.read_text(encoding="utf-8")
                if self._tamper_staged_on_cand:
                    cfg_file.write_text("hostname r1\n! TAMPERED_STAGE\n", encoding="utf-8")
        return name

    def set_snapshot(self, name: str) -> None:
        self._snap = name

    def _build_q(self) -> Any:
        class Q:
            def fileParseStatus(self) -> _FakeQ:
                return _FakeQ(lambda **_: pd.DataFrame([{"File_Name": "configs/r1.cfg", "Status": "PASSED", "File_Format": "CISCO_IOS"}]))

            def parseWarning(self) -> _FakeQ:
                return _FakeQ(lambda **_: pd.DataFrame())

            def initIssues(self) -> _FakeQ:
                return _FakeQ(lambda **_: pd.DataFrame())

            def undefinedReferences(self) -> _FakeQ:
                return _FakeQ(lambda **_: pd.DataFrame())

            def nodeProperties(self) -> _FakeQ:
                return _FakeQ(lambda **_: pd.DataFrame([{"Node": "r1", "Configuration_Format": "CISCO_IOS", "Interfaces": []}]))

            def interfaceProperties(self) -> _FakeQ:
                return _FakeQ(lambda **_: pd.DataFrame())

            def layer3Edges(self) -> _FakeQ:
                return _FakeQ(lambda **_: pd.DataFrame())

            def ospfSessionCompatibility(self) -> _FakeQ:
                return _FakeQ(lambda **_: pd.DataFrame())

            def routes(self) -> _FakeQ:
                return _FakeQ(lambda **_: pd.DataFrame())

            def traceroute(self, **_: Any) -> _FakeQ:
                class _Tr:
                    disposition = "ACCEPTED"

                    def __str__(self) -> str:
                        return "ACCEPTED"

                return _FakeQ(
                    lambda **__: pd.DataFrame(
                        [
                            {
                                "Flow": {"ingress_node": "r1", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "ip_protocol": "ICMP", "dst_port": None},
                                "Traces": [_Tr()],
                                "TraceCount": 1,
                            }
                        ]
                    )
                )

            def differentialReachability(self, **_: Any) -> _FakeQ:
                return _FakeQ(lambda **__: pd.DataFrame())

            def compareFilters(self, **_: Any) -> _FakeQ:
                return _FakeQ(lambda **__: pd.DataFrame())

        return Q()


class TestM06R1RemediationH1ToH5(unittest.TestCase):
    def test_h1_overwrite_true_rollback_on_second_and_third_replace_failure(self) -> None:
        """H1: ante fallo en el 2.º o 3.º os.replace, rollback restaura RUN1_PASS sin mezcla."""
        for fail_on_call in (2, 3):
            with self.subTest(fail_on_call=fail_on_call), tempfile.TemporaryDirectory() as td:
                out_dir = Path(td)
                r1 = _sample_rep("RUN1_PASS", "PASS", "11" * 32)
                r2 = _sample_rep("RUN2_FAIL", "FAIL", "22" * 32)
                write_reports(r1, out_dir, stem="rep", overwrite=False)

                orig_json = (out_dir / "rep.json").read_text(encoding="utf-8")
                orig_md = (out_dir / "rep.md").read_text(encoding="utf-8")
                orig_html = (out_dir / "rep.html").read_text(encoding="utf-8")

                real_replace = os.replace
                calls = {"n": 0}

                def _fail_nth(src: Any, dst: Any) -> None:
                    calls["n"] += 1
                    if calls["n"] == fail_on_call:
                        raise PermissionError(f"Injected failure on replace #{fail_on_call}")
                    real_replace(src, dst)

                with patch("nac_validator.reporting.os.replace", side_effect=_fail_nth):
                    with self.assertRaises(PermissionError):
                        write_reports(r2, out_dir, stem="rep", overwrite=True)

                # Ninguna mezcla: los 3 archivos conservan exactamente RUN1_PASS byte a byte
                self.assertEqual((out_dir / "rep.json").read_text(encoding="utf-8"), orig_json)
                self.assertEqual((out_dir / "rep.md").read_text(encoding="utf-8"), orig_md)
                self.assertEqual((out_dir / "rep.html").read_text(encoding="utf-8"), orig_html)
                # Sin archivos temporales, backups ni lockfiles huérfanos
                self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["rep.html", "rep.json", "rep.md"])

    def test_h1_overwrite_false_rollback_leaves_zero_orphan_files(self) -> None:
        """H1: con overwrite=False, fallo en el 2.º os.link elimina el 1.er archivo publicado."""
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            r2 = _sample_rep("RUN2_FAIL", "FAIL", "22" * 32)
            real_link = os.link
            calls = {"n": 0}

            def _fail_second_link(src: Any, dst: Any) -> None:
                calls["n"] += 1
                if calls["n"] == 2:
                    raise PermissionError("Injected failure on 2nd os.link")
                real_link(src, dst)

            with patch("nac_validator.reporting.os.link", side_effect=_fail_second_link):
                with self.assertRaises(PermissionError):
                    write_reports(r2, out_dir, stem="fresh", overwrite=False)

            self.assertEqual(list(out_dir.iterdir()), [])

    def test_h2_concurrent_processes_same_stem_overwrite_false_strict_exclusion(self) -> None:
        """H2: dos procesos reales concurrentes con overwrite=False -> exactamente 1 éxito y 1 FileExistsError."""
        ctx = multiprocessing.get_context("spawn")
        trials = 10
        with tempfile.TemporaryDirectory() as td:
            for i in range(trials):
                d = Path(td) / f"trial_{i:02d}"
                d.mkdir()
                barrier = ctx.Barrier(2)
                q: Any = ctx.Queue()
                p1 = ctx.Process(target=_mp_worker, args=(str(d), "race", "PROC_A_PASS", "PASS", "aa" * 32, barrier, q))
                p2 = ctx.Process(target=_mp_worker, args=(str(d), "race", "PROC_B_FAIL", "FAIL", "bb" * 32, barrier, q))
                p1.start()
                p2.start()
                p1.join(timeout=20)
                p2.join(timeout=20)
                outcomes = {}
                while not q.empty():
                    lbl, st = q.get()
                    outcomes[lbl] = st
                self.assertEqual(sorted(outcomes.values()), ["FileExistsError", "SUCCESS"], f"trial {i}: {outcomes}")
                # Sin locks residuales y trío 100 % coherente del ganador
                self.assertEqual(sorted(p.name for p in d.iterdir()), ["race.html", "race.json", "race.md"])
                winner = json.loads((d / "race.json").read_text(encoding="utf-8"))["result"]["policy_set_name"]
                self.assertIn(winner, (d / "race.md").read_text(encoding="utf-8"))
                self.assertIn(winner, (d / "race.html").read_text(encoding="utf-8"))

    def test_h2_active_lockfile_blocks_overwrite_false_without_removing_foreign_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            foreign_lock = d / ".locked_rep.nac.lock"
            foreign_lock.write_text("pid=999999\n", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                write_reports(_sample_rep("A", "PASS", "aa" * 32), d, stem="locked_rep", overwrite=False)
            self.assertTrue(foreign_lock.exists())

    def test_h3_frozen_staging_isolates_from_source_mutation_and_records_analyzed_files_hash(self) -> None:
        """H3: mutar el directorio origen tras iniciar validate_change no altera el snapshot congelado ni su huella."""
        cfg = ValidationConfig(
            name="h3_unit",
            description="H3 test",
            inventory=InventorySpec(required_nodes=("r1",)),
            completeness_rules=CompletenessRules(),
            policies=(
                PolicySpec(
                    id="P1",
                    description="Ping",
                    start_location="r1",
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.2",
                    protocol="ICMP",
                    expected_action="allow",
                ),
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            ref_d = Path(td) / "ref"
            cand_d = Path(td) / "cand"
            (ref_d / "configs").mkdir(parents=True)
            (cand_d / "configs").mkdir(parents=True)
            (ref_d / "configs" / "r1.cfg").write_text("hostname r1\n", encoding="utf-8")
            (cand_d / "configs" / "r1.cfg").write_text("hostname r1\n! ORIGINAL\n", encoding="utf-8")
            (cand_d / "README_IGNORED.txt").write_text("extra\n", encoding="utf-8")

            orig_cand_fp = compute_directory_fingerprint(cand_d)["sha256"]
            fake_bf = _StageAwareFakeSession(mutate_source_on_ref=cand_d)
            rep = validate_change(ref_d, cand_d, cfg, session=fake_bf)  # type: ignore[arg-type]

            # Batfish recibió el contenido ORIGINAL congelado, no el mutado
            self.assertEqual(fake_bf.recorded_cfg_content_on_cand, "hostname r1\n! ORIGINAL\n")
            fps = rep["metadata"]["input_fingerprints"]
            self.assertEqual(fps["candidate_snapshot_sha256"], orig_cand_fp)
            self.assertTrue(fps["staged_integrity_verified"])
            # Huella específica de archivos analizados (fileParseStatus): 1 archivo (excluye README_IGNORED.txt)
            self.assertEqual(fps["candidate_file_count"], 2)
            self.assertEqual(fps["candidate_analyzed_file_count"], 1)
            self.assertIsNotNone(fps["candidate_analyzed_files_sha256"])
            self.assertNotEqual(fps["candidate_analyzed_files_sha256"], fps["candidate_snapshot_sha256"])

    def test_h3_aborts_explicitly_if_staged_copy_tampered_during_init(self) -> None:
        """H3: si la copia congelada se altera durante init_snapshot, aborta con BatfishOperationalError."""
        cfg = ValidationConfig(
            name="h3_tamper",
            description="",
            inventory=InventorySpec(required_nodes=("r1",)),
            completeness_rules=CompletenessRules(),
            policies=(
                PolicySpec(
                    id="P1",
                    description="Ping",
                    start_location="r1",
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.2",
                    protocol="ICMP",
                    expected_action="allow",
                ),
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "snap"
            (d / "configs").mkdir(parents=True)
            (d / "configs" / "r1.cfg").write_text("hostname r1\n", encoding="utf-8")
            fake_bf = _StageAwareFakeSession(tamper_staged_on_cand=True)
            with self.assertRaisesRegex(BatfishOperationalError, "Integridad comprometida"):
                validate_change(d, d, cfg, session=fake_bf)  # type: ignore[arg-type]

    def test_h4_and_h5_parity_bad_parse_files_routes_in_md_and_critical_badge_in_html(self) -> None:
        """H4 y H5: bad_parse_files visible en MD y DOM HTML; filas routes en MD; CRITICAL en badge-fail."""
        rep = _sample_rep("PARITY_R1", "FAIL", "ef" * 32)
        md = render_markdown_report(rep)
        ht = render_html_report(rep)
        ht_dom = ht.split('<script id="nac-report-json"')[0]

        # H4: bad_parse_files presente en MD y en DOM HTML (incluso con issues=[])
        self.assertIn("bad_parse_files=`1`", md)
        self.assertIn("[BAD_PARSE_FILE]", md)
        self.assertIn("configs/edge-dc.cfg", md)
        self.assertIn("PARTIALLY_UNRECOGNIZED", md)
        self.assertIn("configs/edge-dc.cfg", ht_dom)
        self.assertIn("PARTIALLY_UNRECOGNIZED", ht_dom)

        # H5a: filas de routes_differential en Markdown
        self.assertIn("10.60.20.0/24", md)
        self.assertIn("10.200.1.2", md)
        self.assertIn("edge-campus", md)

        # H5b: severidad CRITICAL en badge-fail en HTML
        self.assertIn('<span class="badge badge-fail">CRITICAL</span>', ht_dom)

        # H3: huella de archivos analizados visible en MD y HTML
        self.assertIn("Huellas SHA-256 de archivos analizados por Batfish", md)
        self.assertIn("Analizados por Batfish", ht_dom)


if __name__ == "__main__":
    unittest.main(verbosity=2)
