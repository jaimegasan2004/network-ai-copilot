"""
NAC-MVP-M04 — Pruebas unitarias exhaustivas para:
- R5: las 9 transiciones posibles (PASS/FAIL/UNKNOWN x PASS/FAIL/UNKNOWN),
      coherencia del veredicto global, referencia UNKNOWN + candidato PASS -> UNKNOWN,
      incumplimiento candidato + incertidumbres -> FAIL conservando incertidumbres,
      y regresiones + correcciones simultáneas.
- R6: consistencia del escenario 11 (has_functional_diff=True con filtros de interfaz
      Incoming/Outgoing_Filter_Name), distinción consultas nativas vs. impacto en políticas,
      estados EXECUTED/SKIPPED/INCOMPLETE/FAILED, ausencia de PASS_NO_IMPACT absoluto
      (PASS_NO_OBSERVED_DIFF_IN_SCOPE) y paridad JSON <-> Markdown.
- Observación residual de M03: cabecera efectiva ausente/incompleta/incoherente -> UNKNOWN
      (nunca PASS/FAIL) y disposiciones ambiguas/desconocidas en allow -> UNKNOWN (nunca FAIL).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any

import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from nac_validator.engine import _collect_differential_evidence, extract_all_traces
from nac_validator.evaluator import (
    classify_policy_transition,
    evaluate_policy_on_snapshot,
    summarize_overall_verdict,
)
from nac_validator.models import CompletenessRules, InventorySpec, PolicySpec, ValidationConfig
from nac_validator.reporting import render_markdown_report


class _FakeTrace:
    def __init__(self, disp: str) -> None:
        self.disposition = disp

    def __str__(self) -> str:
        return self.disposition


class TestM04ResidualFlowIdentityAndDispositions(unittest.TestCase):
    def setUp(self) -> None:
        self.complete_ok = {"snapshot": "cand", "complete": True, "issues": []}
        self.tcp_allow = PolicySpec(
            id="TCP_ALLOW",
            description="Allow HTTPS",
            start_location="host-hq",
            src_ip="172.16.10.20",
            dst_ip="172.16.40.20",
            protocol="TCP",
            dst_port=443,
            expected_action="allow",
        )
        self.icmp_allow = PolicySpec(
            id="ICMP_ALLOW",
            description="Allow ICMP",
            start_location="host-hq",
            src_ip="172.16.10.20",
            dst_ip="172.16.40.20",
            protocol="ICMP",
            dst_port=None,
            expected_action="allow",
        )
        self.valid_tcp_hdr = {
            "ingress_node": "host-hq",
            "src_ip": "172.16.10.20",
            "dst_ip": "172.16.40.20",
            "ip_protocol": "TCP",
            "dst_port": 443,
        }

    def test_residual_missing_effective_header_yields_unknown_never_pass_or_fail(self) -> None:
        df_opaque = pd.DataFrame([{"Flow": "opaque_string", "Traces": [_FakeTrace("ACCEPTED")], "TraceCount": 1}])
        bundle_ok = extract_all_traces(df_opaque)
        self.assertIn("MISSING_EFFECTIVE_HEADER", bundle_ok["flow_identity_issues"])
        res_pass = evaluate_policy_on_snapshot(self.tcp_allow, self.complete_ok, bundle_ok)
        self.assertEqual(res_pass["status"], "UNKNOWN")
        self.assertFalse(res_pass["flow_identity_verified"])

        # Tampoco emite FAIL si la cabecera falta (no podemos saber qué flujo falló)
        df_denied = pd.DataFrame([{"Flow": None, "Traces": [_FakeTrace("DENIED_IN")], "TraceCount": 1}])
        res_denied = evaluate_policy_on_snapshot(self.tcp_allow, self.complete_ok, extract_all_traces(df_denied))
        self.assertEqual(res_denied["status"], "UNKNOWN")
        self.assertFalse(res_denied["flow_identity_verified"])

    def test_residual_incomplete_effective_header_fields_yield_unknown(self) -> None:
        for missing_field in ("ingress_node", "src_ip", "dst_ip", "ip_protocol", "dst_port"):
            with self.subTest(missing_field=missing_field):
                hdr = dict(self.valid_tcp_hdr)
                hdr[missing_field] = None
                df = pd.DataFrame([{"Flow": hdr, "Traces": [_FakeTrace("ACCEPTED")], "TraceCount": 1}])
                res = evaluate_policy_on_snapshot(self.tcp_allow, self.complete_ok, extract_all_traces(df))
                self.assertEqual(res["status"], "UNKNOWN")
                self.assertFalse(res["flow_identity_verified"])
                self.assertTrue(any(missing_field in msg for msg in res["flow_identity_issues"]))

    def test_residual_incoherent_effective_header_fields_yield_unknown(self) -> None:
        for field, bad_val in (
            ("ingress_node", "gw-hq"),
            ("src_ip", "172.16.10.99"),
            ("dst_ip", "172.16.40.99"),
            ("ip_protocol", "ICMP"),
            ("dst_port", 80),
        ):
            with self.subTest(field=field, bad_val=bad_val):
                hdr = dict(self.valid_tcp_hdr)
                hdr[field] = bad_val
                df = pd.DataFrame([{"Flow": hdr, "Traces": [_FakeTrace("ACCEPTED")], "TraceCount": 1}])
                res = evaluate_policy_on_snapshot(self.tcp_allow, self.complete_ok, extract_all_traces(df))
                self.assertEqual(res["status"], "UNKNOWN")
                self.assertFalse(res["flow_identity_verified"])

    def test_residual_icmp_unexpected_port_in_header_yields_unknown(self) -> None:
        hdr = {
            "ingress_node": "host-hq",
            "src_ip": "172.16.10.20",
            "dst_ip": "172.16.40.20",
            "ip_protocol": "ICMP",
            "dst_port": 80,
        }
        df = pd.DataFrame([{"Flow": hdr, "Traces": [_FakeTrace("ACCEPTED")], "TraceCount": 1}])
        res = evaluate_policy_on_snapshot(self.icmp_allow, self.complete_ok, extract_all_traces(df))
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertFalse(res["flow_identity_verified"])

    def test_residual_ambiguous_or_unknown_dispositions_on_allow_yield_unknown_not_fail(self) -> None:
        for amb_disp in ("INSUFFICIENT_INFO", "NO_TRACE", "UNRECOGNIZED_FUTURE_DISP"):
            with self.subTest(disposition=amb_disp):
                df = pd.DataFrame([{"Flow": self.valid_tcp_hdr, "Traces": [_FakeTrace(amb_disp)], "TraceCount": 1}])
                res = evaluate_policy_on_snapshot(self.tcp_allow, self.complete_ok, extract_all_traces(df))
                self.assertEqual(res["status"], "UNKNOWN")
                self.assertIn("ambigua o desconocida", res["reason"])

        # Con contraejemplo concluyente (DENIED_IN) + INSUFFICIENT_INFO -> sí produce FAIL
        df_mix = pd.DataFrame(
            [
                {
                    "Flow": self.valid_tcp_hdr,
                    "Traces": [_FakeTrace("INSUFFICIENT_INFO"), _FakeTrace("DENIED_IN")],
                    "TraceCount": 2,
                }
            ]
        )
        res_mix = evaluate_policy_on_snapshot(self.tcp_allow, self.complete_ok, extract_all_traces(df_mix))
        self.assertEqual(res_mix["status"], "FAIL")


class TestM04R5AllNineTransitionsAndVerdictCoherence(unittest.TestCase):
    def setUp(self) -> None:
        self.ok_comp = {"snapshot": "s", "complete": True, "issues": []}
        self.empty_diff = {
            "query_statuses": {
                "differential_reachability": {"status": "EXECUTED", "details": "ok"},
                "compare_filters": {"status": "EXECUTED", "details": "ok"},
                "routes_differential": {"status": "EXECUTED", "details": "ok"},
                "interface_properties_differential": {"status": "EXECUTED", "details": "ok"},
            },
            "total_differential_reachability_rows": 0,
            "compare_filters_row_count": 0,
            "routes_diff_row_count": 0,
            "filter_attachment_changes_count": 0,
            "functional_interface_changes_count": 0,
        }

    def _pol(self, pid: str, ref_st: str, cand_st: str) -> dict[str, Any]:
        return {
            "id": pid,
            "reference": {"status": ref_st, "dispositions": [ref_st]},
            "candidate": {"status": cand_st, "dispositions": [cand_st]},
            "change_classification": classify_policy_transition(ref_st, cand_st),
        }

    def test_r5_all_nine_policy_transitions(self) -> None:
        expected = {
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
        self.assertEqual(len(expected), 9)
        for (r, c), code in expected.items():
            with self.subTest(ref=r, cand=c):
                self.assertEqual(classify_policy_transition(r, c), code)

    def test_r5_ref_unknown_cand_pass_yields_global_unknown_with_candidate_compliance_pass(self) -> None:
        summary = summarize_overall_verdict(
            self.ok_comp,
            self.ok_comp,
            [self._pol("P1", "PASS", "PASS"), self._pol("P2", "UNKNOWN", "PASS")],
            self.empty_diff,
        )
        self.assertEqual(summary["overall_status"], "UNKNOWN")
        self.assertEqual(summary["change_verdict"], "UNKNOWN_REFERENCE_POLICY_INDETERMINATE")
        self.assertEqual(summary["candidate_compliance_status"], "PASS")
        self.assertEqual(summary["reference_compliance_status"], "UNKNOWN")
        self.assertEqual(summary["reference_unknown_policies"], ["P2"])
        self.assertEqual(summary["candidate_unknown_policies"], [])
        self.assertEqual(summary["indeterminate_comparisons"], ["P2"])
        self.assertTrue(summary["has_uncertainties"])

    def test_r5_ref_unknown_cand_fail_yields_global_fail_preserving_uncertainties(self) -> None:
        summary = summarize_overall_verdict(
            self.ok_comp,
            self.ok_comp,
            [self._pol("P1", "UNKNOWN", "FAIL")],
            self.empty_diff,
        )
        self.assertEqual(summary["overall_status"], "FAIL")
        self.assertEqual(summary["change_verdict"], "FAIL_NON_COMPLIANT_INDETERMINATE_BASELINE")
        self.assertEqual(summary["candidate_compliance_status"], "FAIL")
        self.assertEqual(summary["reference_unknown_policies"], ["P1"])
        self.assertTrue(summary["has_uncertainties"])

    def test_r5_simultaneous_regressions_remediations_preexisting_and_uncertainties(self) -> None:
        pols = [
            self._pol("P_REG", "PASS", "FAIL"),
            self._pol("P_REM", "FAIL", "PASS"),
            self._pol("P_PRE", "FAIL", "FAIL"),
            self._pol("P_OK", "PASS", "PASS"),
            self._pol("P_REF_UNK", "UNKNOWN", "PASS"),
            self._pol("P_CAND_UNK", "PASS", "UNKNOWN"),
        ]
        summary = summarize_overall_verdict(self.ok_comp, self.ok_comp, pols, self.empty_diff)
        self.assertEqual(summary["overall_status"], "FAIL")
        self.assertEqual(summary["change_verdict"], "FAIL_NEW_REGRESSION_WITH_REMEDIATIONS")
        self.assertEqual(summary["candidate_compliance_status"], "FAIL")
        self.assertEqual(summary["new_regressions"], ["P_REG"])
        self.assertEqual(summary["remediated_policies"], ["P_REM"])
        self.assertEqual(summary["preexisting_violations"], ["P_PRE"])
        self.assertEqual(summary["unchanged_compliant"], ["P_OK"])
        self.assertEqual(summary["reference_unknown_policies"], ["P_REF_UNK"])
        self.assertEqual(summary["candidate_unknown_policies"], ["P_CAND_UNK"])
        self.assertEqual(summary["indeterminate_comparisons"], ["P_REF_UNK", "P_CAND_UNK"])
        self.assertTrue(summary["has_uncertainties"])

    def test_r5_failed_differential_query_blocks_global_pass(self) -> None:
        diff_failed = dict(self.empty_diff)
        diff_failed["query_statuses"] = {
            "differential_reachability": {"status": "FAILED", "details": "HTTP 500"},
            "compare_filters": {"status": "EXECUTED", "details": "ok"},
            "routes_differential": {"status": "EXECUTED", "details": "ok"},
            "interface_properties_differential": {"status": "EXECUTED", "details": "ok"},
        }
        summary = summarize_overall_verdict(
            self.ok_comp, self.ok_comp, [self._pol("P1", "PASS", "PASS")], diff_failed
        )
        self.assertEqual(summary["overall_status"], "UNKNOWN")
        self.assertEqual(summary["change_verdict"], "UNKNOWN_DIFFERENTIAL_QUERY_FAILED")
        self.assertEqual(summary["failed_differential_queries"], ["differential_reachability"])


class TestM04R6DifferentialConsistencyAndParity(unittest.TestCase):
    def test_r6_scenario_11_consistent_with_filter_attachment_and_policy_impact(self) -> None:
        ok_comp = {"snapshot": "s", "complete": True, "issues": []}
        pols = [
            {
                "id": "B1_SSH_ALLOW",
                "reference": {"status": "PASS", "dispositions": ["ACCEPTED", "ACCEPTED"]},
                "candidate": {"status": "PASS", "dispositions": ["ACCEPTED", "ACCEPTED"]},
                "change_classification": "UNCHANGED_COMPLIANT",
            },
            {
                "id": "B2_HTTP_ALLOW",
                "reference": {"status": "PASS", "dispositions": ["ACCEPTED", "ACCEPTED"]},
                "candidate": {"status": "FAIL", "dispositions": ["ACCEPTED", "DENIED_IN"]},
                "change_classification": "NEW_REGRESSION",
            },
        ]
        diff = {
            "query_statuses": {
                "differential_reachability": {"status": "EXECUTED", "details": "2/2"},
                "compare_filters": {"status": "INCOMPLETE", "details": "restringido a gw-branch"},
                "routes_differential": {"status": "EXECUTED", "details": "ok"},
                "interface_properties_differential": {"status": "EXECUTED", "details": "ok"},
            },
            "total_differential_reachability_rows": 0,
            "compare_filters_row_count": 0,
            "routes_diff_row_count": 0,
            "filter_attachment_changes_count": 1,
            "functional_interface_changes_count": 0,
        }
        summary = summarize_overall_verdict(ok_comp, ok_comp, pols, diff)
        self.assertEqual(summary["overall_status"], "FAIL")
        self.assertEqual(summary["change_verdict"], "FAIL_NEW_REGRESSION")
        self.assertTrue(summary["has_functional_diff"])
        self.assertTrue(summary["native_differential_diff_detected"])
        self.assertTrue(summary["policy_impact_detected"])
        self.assertIn("interface_filter_attachment_changes", summary["functional_diff_sources"])
        self.assertIn("policy_behavior_changes", summary["functional_diff_sources"])
        self.assertEqual(summary["incomplete_or_skipped_differential_queries"], ["compare_filters"])

    def test_r6_no_overconfident_no_impact_claim(self) -> None:
        ok_comp = {"snapshot": "s", "complete": True, "issues": []}
        pols = [
            {
                "id": "P1",
                "reference": {"status": "PASS", "dispositions": ["ACCEPTED"]},
                "candidate": {"status": "PASS", "dispositions": ["ACCEPTED"]},
                "change_classification": "UNCHANGED_COMPLIANT",
            }
        ]
        summary = summarize_overall_verdict(ok_comp, ok_comp, pols, {})
        self.assertEqual(summary["overall_status"], "PASS")
        self.assertEqual(summary["change_verdict"], "PASS_NO_OBSERVED_DIFF_IN_SCOPE")
        self.assertIn("dentro del alcance consultado", summary["change_impact_statement"])

    def test_r6_collect_differential_evidence_captures_in_out_filters_and_query_statuses(self) -> None:
        class _Ans:
            def __init__(self, df: pd.DataFrame) -> None:
                self._df = df

            def frame(self) -> pd.DataFrame:
                return self._df

        class _Q:
            def __init__(self, fn: Any) -> None:
                self._fn = fn

            def answer(self, **kwargs: Any) -> _Ans:
                return _Ans(self._fn(**kwargs))

        class _MockBF:
            class q:
                @staticmethod
                def differentialReachability(**_: Any) -> _Q:
                    return _Q(lambda **__: pd.DataFrame())

                @staticmethod
                def compareFilters(**_: Any) -> _Q:
                    def _boom(**__: Any) -> pd.DataFrame:
                        raise RuntimeError("simulated compareFilters failure")

                    return _Q(_boom)

                @staticmethod
                def routes(**_: Any) -> _Q:
                    return _Q(lambda **__: pd.DataFrame())

                @staticmethod
                def interfaceProperties(**_: Any) -> _Q:
                    return _Q(
                        lambda **__: pd.DataFrame(
                            [
                                {
                                    "Interface": "core-b[GigabitEthernet0/0]",
                                    "Reference_Incoming_Filter_Name": None,
                                    "Snapshot_Incoming_Filter_Name": "ACL_NEW_IN",
                                    "Reference_Outgoing_Filter_Name": "ACL_OLD_OUT",
                                    "Snapshot_Outgoing_Filter_Name": None,
                                    "Reference_Description": "a",
                                    "Snapshot_Description": "a",
                                }
                            ]
                        )
                    )

        cfg = ValidationConfig(
            name="diff_test",
            description="",
            inventory=InventorySpec(required_nodes=("core-b", "host-a")),
            completeness_rules=CompletenessRules(),
            policies=(
                PolicySpec(
                    id="P1",
                    description="Allow",
                    start_location="host-a",
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.2",
                    protocol="ICMP",
                    expected_action="allow",
                ),
                PolicySpec(
                    id="P2_SKIP",
                    description="Missing start",
                    start_location="host-missing",
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.2",
                    protocol="ICMP",
                    expected_action="allow",
                ),
            ),
        )
        state = {"completeness": {"present_nodes": ["core-b", "host-a"]}}
        diff = _collect_differential_evidence(_MockBF(), "ref", "cand", cfg, state, state)  # type: ignore[arg-type]

        self.assertEqual(diff["query_statuses"]["differential_reachability"]["status"], "INCOMPLETE")
        self.assertEqual(diff["query_statuses"]["compare_filters"]["status"], "FAILED")
        self.assertEqual(diff["query_statuses"]["routes_differential"]["status"], "EXECUTED")
        self.assertEqual(diff["query_statuses"]["interface_properties_differential"]["status"], "EXECUTED")
        self.assertEqual(diff["filter_attachment_changes_count"], 2)
        changes = diff["interface_properties_differential"]["filter_attachment_changes"]
        self.assertEqual(changes[0]["direction"], "in")
        self.assertEqual(changes[0]["candidate_filter"], "ACL_NEW_IN")
        self.assertEqual(changes[1]["direction"], "out")
        self.assertEqual(changes[1]["reference_filter"], "ACL_OLD_OUT")

    def test_r6_json_markdown_parity(self) -> None:
        report = {
            "metadata": {"deterministic_sha256": "abc123"},
            "result": {
                "policy_set_name": "parity_test",
                "policy_set_description": "Test paridad JSON y Markdown",
                "max_traces": 256,
                "reference_snapshot": "ref",
                "candidate_snapshot": "cand",
                "summary": {
                    "overall_status": "FAIL",
                    "change_verdict": "FAIL_NEW_REGRESSION_WITH_REMEDIATIONS",
                    "candidate_compliance_status": "FAIL",
                    "reference_compliance_status": "FAIL",
                    "change_impact_statement": "Impacto mixto verificado.",
                    "policy_status_counts": {"PASS": 1, "FAIL": 1, "UNKNOWN": 0},
                    "reference_policy_status_counts": {"PASS": 1, "FAIL": 1, "UNKNOWN": 0},
                    "has_functional_diff": True,
                    "native_differential_diff_detected": True,
                    "policy_impact_detected": True,
                    "functional_diff_sources": ["interface_filter_attachment_changes", "policy_behavior_changes"],
                    "new_regressions": ["P_REG"],
                    "remediated_policies": ["P_REM"],
                    "preexisting_violations": [],
                    "reference_unknown_policies": [],
                    "candidate_unknown_policies": [],
                    "indeterminate_comparisons": [],
                },
                "completeness": {
                    "reference": {
                        "snapshot": "ref",
                        "complete": True,
                        "missing_nodes": [],
                        "missing_filters": [],
                        "disconnected_hosts": [],
                        "relevant_parse_warnings_count": 0,
                        "init_issues_count": 0,
                        "undefined_references_count": 0,
                        "issues": [],
                    },
                    "candidate": {
                        "snapshot": "cand",
                        "complete": True,
                        "missing_nodes": [],
                        "missing_filters": [],
                        "disconnected_hosts": [],
                        "relevant_parse_warnings_count": 0,
                        "init_issues_count": 0,
                        "undefined_references_count": 0,
                        "issues": [],
                    },
                },
                "policies": [
                    {
                        "id": "P_REG",
                        "description": "HTTP",
                        "expected_action": "allow",
                        "flow_spec": {
                            "start_location": "host-hq",
                            "src_ip": "172.16.10.20",
                            "dst_ip": "172.16.40.20",
                            "protocol": "TCP",
                            "dst_port": 80,
                        },
                        "reference": {"status": "PASS", "reason": "ok", "flow_identity_verified": True},
                        "candidate": {
                            "status": "FAIL",
                            "reason": "bloqueado",
                            "trace_count": 2,
                            "retrieved_trace_count": 2,
                            "available_trace_count": 2,
                            "coverage_complete": True,
                            "dispositions": ["ACCEPTED", "DENIED_IN"],
                            "flow_identity_verified": True,
                        },
                        "change_classification": "NEW_REGRESSION",
                        "evidence": {
                            "candidate_traces": ["ACCEPTED", "DENIED_IN"],
                            "differential_reachability_count": 0,
                            "differential_reachability_status": "EXECUTED",
                        },
                    }
                ],
                "differential": {
                    "query_statuses": {
                        "compare_filters": {"status": "INCOMPLETE", "details": "acotado"},
                        "interface_properties_differential": {"status": "EXECUTED", "details": "ok"},
                    },
                    "compare_filters": {"status": "INCOMPLETE", "row_count": 0, "rows": []},
                    "routes_differential": {"status": "EXECUTED", "row_count": 0, "rows": []},
                    "interface_properties_differential": {
                        "filter_attachment_changes": [
                            {
                                "interface": "core-b[GigabitEthernet0/0]",
                                "direction": "in",
                                "reference_filter": None,
                                "candidate_filter": "ACL_CORE_B_BLOCK_HTTP",
                            }
                        ],
                        "functional_interface_changes": [],
                        "description_changed_interfaces": [],
                    },
                },
            },
        }
        md = render_markdown_report(report)
        for expected_token in (
            "FAIL_NEW_REGRESSION_WITH_REMEDIATIONS",
            "Referencia=`FAIL` | Candidato=`FAIL`",
            "regresiones=`['P_REG']`",
            "correcciones=`['P_REM']`",
            "consultas nativas=`True`",
            "impacto en políticas=`True`",
            "interface_filter_attachment_changes",
            "core-b[GigabitEthernet0/0]` (`in`): `None` → `ACL_CORE_B_BLOCK_HTTP`",
            "`compare_filters` (`INCOMPLETE`)",
        ):
            self.assertIn(expected_token, md)


if __name__ == "__main__":
    unittest.main(verbosity=2)
