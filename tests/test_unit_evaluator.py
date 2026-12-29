"""
Pruebas unitarias rápidas (sin necesidad de Docker) para verificar las reglas
críticas del evaluador y de la compuerta de completitud de nac_validator.

Adaptación NAC-MVP-M03 (justificada):
Bajo el contrato R3, un bundle de trazas sin `available_trace_count` (`TraceCount`
ausente) impide emitir PASS y produce UNKNOWN. Por ello, los bundles sintéticos
de prueba aportan ahora `available_trace_count` igual al número de disposiciones
cuando representan cobertura completa.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nac_validator.completeness import evaluate_completeness
from nac_validator.evaluator import (
    classify_policy_transition,
    evaluate_policy_on_snapshot,
    summarize_overall_verdict,
)
from nac_validator.models import CompletenessRules, InventorySpec, PolicySpec


class TestEvaluatorRules(unittest.TestCase):
    def setUp(self) -> None:
        self.complete_ok = {"snapshot": "cand", "complete": True, "issues": []}
        self.complete_bad = {
            "snapshot": "cand",
            "complete": False,
            "issues": [{"code": "MISSING_REQUIRED_NODES", "severity": "CRITICAL"}],
        }
        self.allow_pol = PolicySpec(
            id="P_ALLOW",
            description="Allow HTTP",
            start_location="host-a",
            src_ip="10.1.1.10",
            dst_ip="10.2.2.10",
            protocol="TCP",
            dst_port=80,
            expected_action="allow",
        )
        self.deny_pol = PolicySpec(
            id="P_DENY",
            description="Deny RDP",
            start_location="host-a",
            src_ip="10.1.1.10",
            dst_ip="10.2.2.10",
            protocol="TCP",
            dst_port=3389,
            expected_action="deny",
        )

        self.allow_hdr = [
            {
                "ingress_node": "host-a",
                "src_ip": "10.1.1.10",
                "dst_ip": "10.2.2.10",
                "ip_protocol": "TCP",
                "dst_port": 80,
            }
        ]
        self.deny_hdr = [
            {
                "ingress_node": "host-a",
                "src_ip": "10.1.1.10",
                "dst_ip": "10.2.2.10",
                "ip_protocol": "TCP",
                "dst_port": 3389,
            }
        ]

    def test_multitrace_ecmp_partial_failure_is_fail(self) -> None:
        """No evaluar solo traces[0]: si traza 1 es ACCEPTED y traza 2 es DENIED_IN -> FAIL."""
        res = evaluate_policy_on_snapshot(
            self.allow_pol,
            self.complete_ok,
            {"dispositions": ["ACCEPTED", "DENIED_IN"], "available_trace_count": 2, "effective_headers": self.allow_hdr},
        )
        self.assertEqual(res["status"], "FAIL")
        self.assertEqual(res["trace_count"], 2)
        self.assertFalse(res["all_traces_consistent"])

    def test_multitrace_ecmp_all_accepted_is_pass(self) -> None:
        res = evaluate_policy_on_snapshot(
            self.allow_pol,
            self.complete_ok,
            {"dispositions": ["ACCEPTED", "ACCEPTED"], "available_trace_count": 2, "effective_headers": self.allow_hdr},
        )
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["trace_count"], 2)

    def test_deny_policy_no_route_is_unknown_not_pass(self) -> None:
        """NO_ROUTE nunca constituye prueba suficiente de cumplimiento de política deny."""
        res = evaluate_policy_on_snapshot(
            self.deny_pol,
            self.complete_ok,
            {"dispositions": ["NO_ROUTE"], "available_trace_count": 1, "effective_headers": self.deny_hdr},
        )
        self.assertEqual(res["status"], "UNKNOWN")

    def test_deny_policy_partial_no_route_and_denied_in_is_unknown(self) -> None:
        res = evaluate_policy_on_snapshot(
            self.deny_pol,
            self.complete_ok,
            {"dispositions": ["DENIED_IN", "NO_ROUTE"], "available_trace_count": 2, "effective_headers": self.deny_hdr},
        )
        self.assertEqual(res["status"], "UNKNOWN")

    def test_deny_policy_all_denied_out_is_pass(self) -> None:
        res = evaluate_policy_on_snapshot(
            self.deny_pol,
            self.complete_ok,
            {"dispositions": ["DENIED_OUT", "DENIED_OUT"], "available_trace_count": 2, "effective_headers": self.deny_hdr},
        )
        self.assertEqual(res["status"], "PASS")

    def test_deny_policy_any_accepted_is_fail(self) -> None:
        res = evaluate_policy_on_snapshot(
            self.deny_pol,
            self.complete_ok,
            {"dispositions": ["DENIED_IN", "ACCEPTED"], "available_trace_count": 2, "effective_headers": self.deny_hdr},
        )
        self.assertEqual(res["status"], "FAIL")

    def test_incomplete_snapshot_forces_unknown(self) -> None:
        res = evaluate_policy_on_snapshot(
            self.allow_pol,
            self.complete_bad,
            {"dispositions": ["ACCEPTED"], "available_trace_count": 1, "effective_headers": self.allow_hdr},
        )
        self.assertEqual(res["status"], "UNKNOWN")

    def test_preexisting_vs_new_regression(self) -> None:
        self.assertEqual(classify_policy_transition("PASS", "FAIL"), "NEW_REGRESSION")
        self.assertEqual(classify_policy_transition("FAIL", "FAIL"), "PREEXISTING_VIOLATION")
        self.assertEqual(classify_policy_transition("FAIL", "PASS"), "REMEDIATED")
        self.assertEqual(classify_policy_transition("PASS", "PASS"), "UNCHANGED_COMPLIANT")

    def test_incomplete_reference_does_not_yield_pass(self) -> None:
        ref_bad = {"snapshot": "ref", "complete": False, "issues": [{"code": "RELEVANT_PARSE_WARNINGS"}]}
        cand_ok = {"snapshot": "cand", "complete": True, "issues": []}
        pol_results = [
            {
                "id": "P1",
                "reference": {"status": "UNKNOWN"},
                "candidate": {"status": "PASS"},
                "change_classification": "REFERENCE_UNKNOWN_CANDIDATE_PASS",
            }
        ]
        summary = summarize_overall_verdict(ref_bad, cand_ok, pol_results, {})
        self.assertEqual(summary["overall_status"], "UNKNOWN")
        self.assertEqual(summary["change_verdict"], "UNKNOWN_INCOMPLETE_REFERENCE")

    def test_completeness_catches_parse_warnings(self) -> None:
        inv = InventorySpec(required_nodes=("r1",))
        rules = CompletenessRules(fail_on_parse_warnings=True)
        comp = evaluate_completeness(
            snapshot_name="snap_warn",
            inventory=inv,
            rules=rules,
            parse_status_rows=[{"File_Name": "configs/r1.cfg", "Status": "PASSED", "File_Format": "CISCO_IOS"}],
            parse_warning_rows=[{"Filename": "configs/r1.cfg", "Line": 5, "Text": "bad cmd", "Comment": "unrecognized"}],
            init_issue_rows=[],
            undefined_ref_rows=[],
            node_rows=[{"Node": "r1"}],
            interface_rows=[],
            l3_edge_rows=[],
        )
        self.assertFalse(comp["complete"])
        self.assertEqual(comp["relevant_parse_warnings_count"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
