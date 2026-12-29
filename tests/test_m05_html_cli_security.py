"""
NAC-MVP-M05 — Pruebas unitarias de interfaz HTML autocontenida, paridad JSON/MD/HTML,
protección XSS/inyección, seguridad de rutas/sobrescritura, restricción de host local
y códigos de salida diferenciados de la CLI (0/1/2/3/4).
"""

from __future__ import annotations

import copy
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from unittest.mock import patch

import requests

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from nac_validator.cli import (
    EXIT_FAIL,
    EXIT_INPUT_ERROR,
    EXIT_OPERATIONAL_ERROR,
    EXIT_PASS,
    EXIT_UNKNOWN,
    main as cli_main,
)
from nac_validator.engine import (
    BatfishOperationalError,
    compute_directory_fingerprint,
    validate_batfish_host,
    validate_change,
)
from nac_validator.html_report import render_html_from_json_file, render_html_report
from nac_validator.models import load_validation_config
from nac_validator.reporting import (
    make_unique_stem,
    render_markdown_report,
    resolve_report_paths,
    validate_report_stem,
    write_reports,
)


class _StrictTagInspector(HTMLParser):
    """Inspecciona todas las etiquetas y atributos reales parseados del HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, list[tuple[str, str | None]]]] = []
        self.script_contents: list[tuple[dict[str, str | None], str]] = []
        self._in_script: dict[str, str | None] | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag.lower(), attrs))
        if tag.lower() == "script":
            self._in_script = dict(attrs)
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script is not None:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script is not None:
            self.script_contents.append((self._in_script, "".join(self._buf)))
            self._in_script = None
            self._buf = []


def _sample_report(overall_status: str = "FAIL") -> dict[str, Any]:
    verdict_map = {
        "PASS": "PASS_REMEDIATED",
        "FAIL": "FAIL_NEW_REGRESSION",
        "UNKNOWN": "UNKNOWN_REFERENCE_POLICY_INDETERMINATE",
    }
    cand_pol_status = "PASS" if overall_status != "FAIL" else "FAIL"
    ref_pol_status = "UNKNOWN" if overall_status == "UNKNOWN" else "PASS"
    trans = {
        "PASS": "REMEDIATED",
        "FAIL": "NEW_REGRESSION",
        "UNKNOWN": "INDETERMINATE_REF_UNKNOWN_CAND_PASS",
    }[overall_status]

    return {
        "metadata": {
            "engine": "nac_validator",
            "engine_version": "0.2.0",
            "batfish_host": "127.0.0.1",
            "network_name": "m05_unit",
            "run_id": "run_aaaaaaaa",
            "batfish_network_id": "m05_unit__run_aaaaaaaa",
            "reference_snapshot_id": "ref__snap_a__run_aaaaaaaa",
            "candidate_snapshot_id": "cand__snap_b__run_aaaaaaaa",
            "input_fingerprints": {
                "reference_snapshot_sha256": "11" * 32,
                "reference_file_count": 6,
                "candidate_snapshot_sha256": "22" * 32,
                "candidate_file_count": 6,
                "policy_config_sha256": "33" * 32,
            },
            "timings_seconds": {"reference_init": 0.1, "candidate_init": 0.1, "total": 0.5},
            "deterministic_sha256": "ab" * 32,
        },
        "result": {
            "policy_set_name": "m05_demo_policy",
            "policy_set_description": "Conjunto de políticas de prueba M05",
            "max_traces": 256,
            "reference_snapshot": "ref_snap",
            "candidate_snapshot": "cand_snap",
            "versions": {
                "python": "3.14.1",
                "pybatfish": "2026.9.17.3748",
                "pandas": "3.1.2",
                "batfish_components": {"Batfish": "2026.08.27.3685", "api_version": "0.0.0"},
            },
            "summary": {
                "overall_status": overall_status,
                "change_verdict": verdict_map[overall_status],
                "candidate_compliance_status": "FAIL" if overall_status == "FAIL" else "PASS",
                "reference_compliance_status": ref_pol_status,
                "change_impact_statement": f"Declaración de impacto para {overall_status}.",
                "policy_status_counts": {
                    "PASS": 1 if cand_pol_status == "PASS" else 0,
                    "FAIL": 1 if cand_pol_status == "FAIL" else 0,
                    "UNKNOWN": 0,
                },
                "reference_policy_status_counts": {
                    "PASS": 1 if ref_pol_status == "PASS" else 0,
                    "FAIL": 0,
                    "UNKNOWN": 1 if ref_pol_status == "UNKNOWN" else 0,
                },
                "reference_complete": True,
                "candidate_complete": True,
                "has_uncertainties": overall_status == "UNKNOWN",
                "has_functional_diff": True,
                "native_differential_diff_detected": True,
                "policy_impact_detected": True,
                "functional_diff_sources": ["interface_filter_attachment_changes", "policy_behavior_changes"],
                "failed_differential_queries": [],
                "incomplete_or_skipped_differential_queries": ["compare_filters"],
                "new_regressions": ["P1_HTTP"] if overall_status == "FAIL" else [],
                "preexisting_violations": [],
                "remediated_policies": ["P1_HTTP"] if overall_status == "PASS" else [],
                "unchanged_compliant": [],
                "unknown_policies": [],
                "candidate_unknown_policies": [],
                "reference_unknown_policies": ["P1_HTTP"] if overall_status == "UNKNOWN" else [],
                "indeterminate_comparisons": ["P1_HTTP"] if overall_status == "UNKNOWN" else [],
            },
            "completeness": {
                "reference": {
                    "snapshot": "ref_snap",
                    "complete": True,
                    "present_nodes": ["gw-hq", "core-b", "host-hq"],
                    "missing_nodes": [],
                    "missing_filters": [],
                    "disconnected_hosts": [],
                    "bad_parse_files": [],
                    "relevant_parse_warnings_count": 0,
                    "init_issues_count": 0,
                    "undefined_references_count": 0,
                    "issues": [],
                },
                "candidate": {
                    "snapshot": "cand_snap",
                    "complete": True,
                    "present_nodes": ["gw-hq", "core-b", "host-hq"],
                    "missing_nodes": [],
                    "missing_filters": [],
                    "disconnected_hosts": [],
                    "bad_parse_files": [],
                    "relevant_parse_warnings_count": 0,
                    "init_issues_count": 0,
                    "undefined_references_count": 0,
                    "issues": [],
                },
            },
            "snapshot_metrics": {
                "reference": {"nodes": 6, "interfaces": 16, "l3_edges": 12, "ospf_sessions": 8, "routes": 62},
                "candidate": {"nodes": 6, "interfaces": 16, "l3_edges": 12, "ospf_sessions": 8, "routes": 62},
            },
            "policies": [
                {
                    "id": "P1_HTTP",
                    "description": "Permitir HTTP (TCP/80) entre sedes",
                    "category": "connectivity",
                    "expected_action": "allow",
                    "deny_enforcement": None,
                    "flow_spec": {
                        "start_location": "host-hq",
                        "src_ip": "172.16.10.20",
                        "dst_ip": "172.16.40.20",
                        "protocol": "TCP",
                        "dst_port": 80,
                        "expected_dst_node": "host-branch",
                    },
                    "reference": {
                        "status": ref_pol_status,
                        "reason": "Evaluación de referencia",
                        "trace_count": 2,
                        "retrieved_trace_count": 2,
                        "available_trace_count": 2,
                        "coverage_complete": True,
                        "coverage_issues": [],
                        "flow_identity_verified": True,
                        "flow_identity_issues": [],
                        "effective_headers": [
                            {
                                "ingress_node": "host-hq",
                                "src_ip": "172.16.10.20",
                                "dst_ip": "172.16.40.20",
                                "ip_protocol": "TCP",
                                "dst_port": 80,
                            }
                        ],
                        "observed_final_nodes": ["host-branch"],
                        "observed_deny_filters": [],
                        "dispositions": ["ACCEPTED", "ACCEPTED"],
                    },
                    "candidate": {
                        "status": cand_pol_status,
                        "reason": "Evaluación de candidato",
                        "trace_count": 2,
                        "retrieved_trace_count": 2,
                        "available_trace_count": 2,
                        "coverage_complete": True,
                        "coverage_issues": [],
                        "flow_identity_verified": True,
                        "flow_identity_issues": [],
                        "effective_headers": [
                            {
                                "ingress_node": "host-hq",
                                "src_ip": "172.16.10.20",
                                "dst_ip": "172.16.40.20",
                                "ip_protocol": "TCP",
                                "dst_port": 80,
                            }
                        ],
                        "observed_final_nodes": ["core-b", "host-branch"],
                        "observed_deny_filters": [
                            {
                                "node": "core-b",
                                "interface": "GigabitEthernet0/0",
                                "filter_name": "ACL_CORE_B_BLOCK_HTTP",
                                "direction": "in",
                                "filter_type": "INGRESS_FILTER",
                            }
                        ]
                        if overall_status == "FAIL"
                        else [],
                        "dispositions": ["ACCEPTED", "DENIED_IN"] if overall_status == "FAIL" else ["ACCEPTED", "ACCEPTED"],
                    },
                    "change_classification": trans,
                    "evidence": {
                        "reference_traces": ["ACCEPTED\n1. node: host-hq"],
                        "candidate_traces": ["DENIED_IN\n1. node: core-b"],
                        "reference_flows": [],
                        "candidate_flows": [
                            {
                                "flow_str": "start=host-hq [172.16.10.20->172.16.40.20:80 TCP]",
                                "effective_header": {
                                    "ingress_node": "host-hq",
                                    "src_ip": "172.16.10.20",
                                    "dst_ip": "172.16.40.20",
                                    "ip_protocol": "TCP",
                                    "dst_port": 80,
                                },
                                "available_trace_count": 2,
                                "retrieved_trace_count": 2,
                                "coverage_complete": True,
                                "coverage_status": "COMPLETE",
                                "coverage_issues": [],
                                "dispositions": ["ACCEPTED", "DENIED_IN"],
                                "traces": [
                                    {
                                        "disposition": "DENIED_IN",
                                        "hops": ["host-hq", "gw-hq", "core-b"],
                                        "final_node": "core-b",
                                        "final_interface": "GigabitEthernet0/0",
                                        "deny_attribution": {
                                            "node": "core-b",
                                            "interface": "GigabitEthernet0/0",
                                            "filter_name": "ACL_CORE_B_BLOCK_HTTP",
                                            "direction": "in",
                                            "filter_type": "INGRESS_FILTER",
                                        },
                                        "permitted_filters": [],
                                        "text": "DENIED_IN\n1. node: host-hq\n2. node: core-b",
                                    }
                                ],
                            }
                        ],
                        "differential_reachability_status": "EXECUTED",
                        "differential_reachability_rows": [],
                        "differential_reachability_count": 0,
                    },
                }
            ],
            "differential": {
                "query_statuses": {
                    "differential_reachability": {"status": "EXECUTED", "details": "1/1 políticas consultadas."},
                    "compare_filters": {"status": "INCOMPLETE", "details": "Alcance acotado."},
                    "routes_differential": {"status": "EXECUTED", "details": "ok"},
                    "interface_properties_differential": {"status": "EXECUTED", "details": "ok"},
                },
                "total_differential_reachability_rows": 0,
                "compare_filters": {"status": "INCOMPLETE", "scope": "RESTRICTED", "details": "acotado", "row_count": 0, "rows": []},
                "routes_differential": {"status": "EXECUTED", "details": "ok", "row_count": 0, "rows": []},
                "interface_properties_differential": {
                    "status": "EXECUTED",
                    "details": "ok",
                    "row_count": 1,
                    "filter_attachment_changes_count": 1,
                    "filter_attachment_changes": [
                        {
                            "interface": "core-b[GigabitEthernet0/0]",
                            "direction": "in",
                            "reference_filter": None,
                            "candidate_filter": "ACL_CORE_B_BLOCK_HTTP",
                        }
                    ],
                    "functional_interface_changes_count": 0,
                    "functional_interface_changes": [],
                    "description_changed_interfaces": [],
                },
            },
        },
    }


class TestM05HtmlReportParityAndSecurity(unittest.TestCase):
    def test_html_self_contained_zero_external_deps_and_strict_csp(self) -> None:
        html_doc = render_html_report(_sample_report("FAIL"))
        # Cero recursos externos (http/https/cdn)
        self.assertNotRegex(html_doc, r"(?i)(https?://|src\s*=\s*['\"]//|href\s*=\s*['\"]//)")
        self.assertIn("Content-Security-Policy", html_doc)
        self.assertIn("default-src 'none'", html_doc)
        # Cero patrones inseguros de DOM en JS
        self.assertNotIn("innerHTML", html_doc)
        self.assertNotIn("outerHTML", html_doc)
        self.assertNotIn("insertAdjacentHTML", html_doc)
        self.assertNotIn("document.write", html_doc)
        self.assertNotIn("eval(", html_doc)

    def test_parity_across_json_markdown_html_for_all_three_global_states(self) -> None:
        for state in ("PASS", "FAIL", "UNKNOWN"):
            with self.subTest(state=state):
                rep = _sample_report(state)
                md = render_markdown_report(rep)
                html_doc = render_html_report(rep)
                summary = rep["result"]["summary"]

                for token in (
                    summary["overall_status"],
                    summary["change_verdict"],
                    summary["change_impact_statement"],
                    rep["metadata"]["deterministic_sha256"],
                    rep["metadata"]["input_fingerprints"]["reference_snapshot_sha256"],
                    rep["metadata"]["input_fingerprints"]["candidate_snapshot_sha256"],
                    rep["metadata"]["input_fingerprints"]["policy_config_sha256"],
                    "P1_HTTP",
                    "ACL_CORE_B_BLOCK_HTTP",
                    "compare_filters",
                    "INCOMPLETE",
                ):
                    self.assertIn(token, md)
                    self.assertIn(token, html_doc)

                # Limitaciones metodológicas visibles
                self.assertIn("Limitaciones Metodológicas", html_doc)
                self.assertIn("Modelado offline estático", html_doc)

    def test_html_determinism_excludes_ephemeral_metadata(self) -> None:
        r1 = _sample_report("PASS")
        r2 = copy.deepcopy(r1)
        r2["metadata"]["run_id"] = "run_bbbbbbbb"
        r2["metadata"]["batfish_network_id"] = "other_net__bbbb"
        r2["metadata"]["reference_snapshot_id"] = "ref__other__bbbb"
        r2["metadata"]["candidate_snapshot_id"] = "cand__other__bbbb"
        r2["metadata"]["timings_seconds"] = {"reference_init": 9.9, "candidate_init": 8.8, "total": 25.0}

        self.assertEqual(render_html_report(r1), render_html_report(r2))

    def test_xss_html_injection_neutralized_across_all_fields(self) -> None:
        payloads = [
            '<script>window.__xss=1;alert("xss")</script>',
            '<img src=x onerror=window.__xss=2>',
            '"><svg/onload=window.__xss=3>',
            '</script><script>window.__xss=4</script>',
            '<!-- --><iframe src="javascript:alert(5)"></iframe>',
        ]
        rep = _sample_report("FAIL")
        rep["result"]["policy_set_name"] = payloads[0]
        rep["result"]["policy_set_description"] = payloads[1]
        rep["result"]["reference_snapshot"] = payloads[2]
        rep["result"]["candidate_snapshot"] = payloads[3]
        rep["result"]["summary"]["change_impact_statement"] = payloads[4]
        pol = rep["result"]["policies"][0]
        pol["description"] = " ".join(payloads)
        pol["candidate"]["reason"] = payloads[0] + " " + payloads[1]
        pol["evidence"]["candidate_flows"][0]["traces"][0]["text"] = payloads[3] + "\n" + payloads[1]
        pol["evidence"]["candidate_flows"][0]["traces"][0]["deny_attribution"]["filter_name"] = payloads[2]
        rep["result"]["differential"]["compare_filters"]["rows"] = [
            {
                "Node": "r1",
                "Filter_Name": payloads[0],
                "Reference_Line_Content": payloads[1],
                "Line_Content": payloads[3],
                "Line_Action": "DENY",
            }
        ]

        html_doc = render_html_report(rep)
        inspector = _StrictTagInspector()
        inspector.feed(html_doc)

        # Solo deben existir exactamente 2 etiquetas <script>: el JSON embebido y nuestro script local
        script_tags = [t for t in inspector.tags if t[0] == "script"]
        self.assertEqual(len(script_tags), 2)

        # Ninguna etiqueta peligrosa inyectada debe haberse parseado como DOM real
        tag_names = {t[0] for t in inspector.tags}
        self.assertNotIn("img", tag_names)
        self.assertNotIn("svg", tag_names)
        self.assertNotIn("iframe", tag_names)

        # Ningún atributo de evento inline (on*) debe existir en ninguna etiqueta HTML
        for tag_name, attrs in inspector.tags:
            for attr_name, _ in attrs:
                self.assertFalse(
                    attr_name.lower().startswith("on"),
                    f"Atributo de evento inline detectado en <{tag_name}>: {attr_name}",
                )

        # El bloque JSON embebido se parsea limpiamente y conserva los textos originales sin ejecutarlos
        json_scripts = [content for attrs, content in inspector.script_contents if attrs.get("id") == "nac-report-json"]
        self.assertEqual(len(json_scripts), 1)
        self.assertNotIn("</script>", json_scripts[0].lower())
        parsed = json.loads(json_scripts[0])
        self.assertEqual(parsed["result"]["policy_set_name"], payloads[0])

    def test_render_html_from_json_file_roundtrip(self) -> None:
        rep = _sample_report("UNKNOWN")
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "rep.json"
            jp.write_text(json.dumps(rep), encoding="utf-8")
            html_doc = render_html_from_json_file(jp)
            self.assertIn("UNKNOWN_REFERENCE_POLICY_INDETERMINATE", html_doc)


class TestM05PathSafetyHostGuardAndCliExitCodes(unittest.TestCase):
    def test_malicious_stems_rejected(self) -> None:
        bad_stems = [
            "",
            "   ",
            "../outside",
            "..\\outside",
            "sub/report",
            "sub\\report",
            "C:report",
            "CON",
            "nul",
            "COM1",
            "LPT9.txt",
            "bad..name",
            ".hidden",
            "trailing.",
            "name with spaces",
            "foo\x00bar",
            "a" * 121,
        ]
        for bad in bad_stems:
            with self.subTest(stem=bad):
                with self.assertRaises(ValueError):
                    validate_report_stem(bad)

    def test_valid_stems_accepted_and_confined(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for ok in ("validation_report", "lab01-pass_v1.0", "11_branch_ecmp_fallo_parcial"):
                paths = resolve_report_paths(td, ok)
                self.assertEqual(paths.json_path.parent, Path(td).resolve())
                self.assertEqual(paths.md_path.parent, Path(td).resolve())
                self.assertEqual(paths.html_path.parent, Path(td).resolve())

    def test_overwrite_protection_and_unique_stem(self) -> None:
        rep = _sample_report("PASS")
        with tempfile.TemporaryDirectory() as td:
            p1 = write_reports(rep, td, stem="demo_run")
            self.assertTrue(p1.json_path.exists())
            self.assertTrue(p1.md_path.exists())
            self.assertTrue(p1.html_path.exists())

            # Sin overwrite=True, debe rechazar y no tocar archivos existentes
            orig_json = p1.json_path.read_text(encoding="utf-8")
            with self.assertRaises(FileExistsError):
                write_reports(_sample_report("FAIL"), td, stem="demo_run", overwrite=False)
            self.assertEqual(p1.json_path.read_text(encoding="utf-8"), orig_json)

            # Con make_unique_stem se obtiene un stem libre sin colisión
            ustem = make_unique_stem(td, "demo_run")
            self.assertNotEqual(ustem, "demo_run")
            p2 = write_reports(_sample_report("FAIL"), td, stem=ustem, overwrite=False)
            self.assertTrue(p2.html_path.exists())

            # Con overwrite=True reemplaza atómicamente los tres archivos
            p3 = write_reports(_sample_report("UNKNOWN"), td, stem="demo_run", overwrite=True)
            self.assertIn("UNKNOWN", p3.html_path.read_text(encoding="utf-8"))

    def test_local_batfish_host_guard(self) -> None:
        for ok in ("127.0.0.1", "localhost", "LOCALHOST", "::1"):
            self.assertEqual(validate_batfish_host(ok), ok.lower())

        for bad in (
            "",
            "   ",
            "0.0.0.0",
            "192.168.1.10",
            "10.0.0.5",
            "batfish.company.local",
            "http://127.0.0.1:9996",
            "127.0.0.1:9996",
            "127.0.0.1 ",
            "localhost/api",
        ):
            with self.subTest(host=bad):
                with self.assertRaises(ValueError):
                    validate_batfish_host(bad)

    def test_validate_change_rejects_non_local_host_before_session(self) -> None:
        cfg = load_validation_config(BASE_DIR / "policies" / "g2g3_standard.json")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            with patch("nac_validator.engine.Session", side_effect=AssertionError("No debía abrir Session")):
                with self.assertRaisesRegex(ValueError, "no autorizado"):
                    validate_change(d, d, cfg, batfish_host="192.168.1.99")

    def test_directory_fingerprint_deterministic_and_sensitive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "dir_a"
            b = Path(td) / "dir_b"
            (a / "configs").mkdir(parents=True)
            (a / "configs" / "r1.cfg").write_text("hostname r1\n", encoding="utf-8")
            shutil.copytree(a, b)

            fp_a = compute_directory_fingerprint(a)
            fp_b = compute_directory_fingerprint(b)
            self.assertEqual(fp_a, fp_b)
            self.assertEqual(fp_a["file_count"], 1)

            (b / "configs" / "r1.cfg").write_text("hostname r1-mod\n", encoding="utf-8")
            self.assertNotEqual(fp_a["sha256"], compute_directory_fingerprint(b)["sha256"])

    def test_cli_exit_codes_for_pass_fail_unknown_input_and_operational_errors(self) -> None:
        policy_path = BASE_DIR / "policies" / "g2g3_standard.json"
        with tempfile.TemporaryDirectory() as td:
            snap = Path(td) / "snap"
            out = Path(td) / "out"
            snap.mkdir()

            # 1) PASS -> 0, FAIL -> 2, UNKNOWN -> 3 (generando JSON + MD + HTML)
            for status, expected_rc in (("PASS", EXIT_PASS), ("FAIL", EXIT_FAIL), ("UNKNOWN", EXIT_UNKNOWN)):
                with self.subTest(status=status):
                    out_buf = io.StringIO()
                    err_buf = io.StringIO()
                    stem = f"case_{status.lower()}"
                    with patch("nac_validator.cli.validate_change", return_value=_sample_report(status)), redirect_stdout(out_buf), redirect_stderr(err_buf):
                        rc = cli_main(
                            [
                                "--reference", str(snap),
                                "--candidate", str(snap),
                                "--policy", str(policy_path),
                                "--out-dir", str(out),
                                "--stem", stem,
                            ]
                        )
                    self.assertEqual(rc, expected_rc)
                    self.assertTrue((out / f"{stem}.json").exists())
                    self.assertTrue((out / f"{stem}.md").exists())
                    self.assertTrue((out / f"{stem}.html").exists())
                    self.assertIn("HTML:", out_buf.getvalue())

            # 2) Sobrescritura bloqueada por defecto (antes de llamar a Batfish) -> 1
            err_buf = io.StringIO()
            with patch("nac_validator.cli.validate_change", side_effect=AssertionError("No debía ejecutar Batfish")), redirect_stderr(err_buf):
                rc_dup = cli_main(
                    [
                        "--reference", str(snap),
                        "--candidate", str(snap),
                        "--policy", str(policy_path),
                        "--out-dir", str(out),
                        "--stem", "case_pass",
                    ]
                )
            self.assertEqual(rc_dup, EXIT_INPUT_ERROR)
            self.assertIn("Ya existen informes previos", err_buf.getvalue())

            # 3) Path traversal en --stem -> 1 antes de Batfish
            err_buf = io.StringIO()
            with patch("nac_validator.cli.validate_change", side_effect=AssertionError("No debía ejecutar Batfish")), redirect_stderr(err_buf):
                rc_trav = cli_main(
                    [
                        "--reference", str(snap),
                        "--candidate", str(snap),
                        "--policy", str(policy_path),
                        "--out-dir", str(out),
                        "--stem", "../escape",
                    ]
                )
            self.assertEqual(rc_trav, EXIT_INPUT_ERROR)

            # 4) Host no local -> 1 antes de Batfish
            err_buf = io.StringIO()
            with patch("nac_validator.cli.validate_change", side_effect=AssertionError("No debía ejecutar Batfish")), redirect_stderr(err_buf):
                rc_host = cli_main(
                    [
                        "--reference", str(snap),
                        "--candidate", str(snap),
                        "--policy", str(policy_path),
                        "--out-dir", str(out),
                        "--stem", "remote_try",
                        "--host", "10.10.10.10",
                    ]
                )
            self.assertEqual(rc_host, EXIT_INPUT_ERROR)
            self.assertIn("no autorizado", err_buf.getvalue())

            # 5) Fallo operativo (Batfish no disponible) -> 4 + aviso de informes obsoletos si --overwrite
            err_buf = io.StringIO()
            with patch(
                "nac_validator.cli.validate_change",
                side_effect=BatfishOperationalError("Connection refused on 127.0.0.1:9996"),
            ), redirect_stderr(err_buf):
                rc_op = cli_main(
                    [
                        "--reference", str(snap),
                        "--candidate", str(snap),
                        "--policy", str(policy_path),
                        "--out-dir", str(out),
                        "--stem", "case_pass",
                        "--overwrite",
                    ]
                )
            self.assertEqual(rc_op, EXIT_OPERATIONAL_ERROR)
            self.assertIn("[ERROR OPERATIVO]", err_buf.getvalue())
            self.assertIn("[AVISO - INFORMES OBSOLETOS]", err_buf.getvalue())

            # 6) --overwrite y --unique-stem incompatibles -> 1
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_mut = cli_main(
                    [
                        "--reference", str(snap),
                        "--candidate", str(snap),
                        "--policy", str(policy_path),
                        "--out-dir", str(out),
                        "--overwrite",
                        "--unique-stem",
                    ]
                )
            self.assertEqual(rc_mut, EXIT_INPUT_ERROR)

    def test_engine_wraps_requests_connection_error_as_operational_error(self) -> None:
        cfg = load_validation_config(BASE_DIR / "policies" / "g2g3_standard.json")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            with patch(
                "nac_validator.engine.Session",
                side_effect=requests.exceptions.ConnectionError("Connection refused"),
            ):
                with self.assertRaises(BatfishOperationalError):
                    validate_change(d, d, cfg, batfish_host="127.0.0.1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
