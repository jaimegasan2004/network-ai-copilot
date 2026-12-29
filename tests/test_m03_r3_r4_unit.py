"""
NAC-MVP-M03 — Pruebas unitarias exhaustivas para las correcciones R3 y R4.

Cubre:
- R3 (cobertura ECMP e identidad del flujo/destino):
  * 32 de 64 trazas favorables (allow y deny) -> UNKNOWN (nunca PASS)
  * Cobertura completa 64/64 -> PASS
  * Cobertura parcial 32/64 con contraejemplo concluyente (allow y deny) -> FAIL
  * TraceCount ausente / None / NaN -> UNKNOWN (impide PASS)
  * TraceCount incoherente (retrieved > available, negativo, bool, float) -> UNKNOWN
  * Respuestas vacías / lista de trazas vacía -> UNKNOWN
  * Cabecera efectiva analizada incoherente con la política -> UNKNOWN
  * Verificación de identidad del nodo destino esperado (correcto -> PASS, incorrecto -> FAIL)
  * Validación acotada de max_traces (1..1024) en JSON y CLI
- R4 (atribución estructurada de bloqueos ACL):
  * Esquema explícito deny_mode ('any_filter' | 'specific_acl') + expected_acl
  * Cero inferencia desde el texto 'description'
  * Bloqueo correcto en ACL exigida -> PASS
  * Bloqueo por otra ACL anterior -> UNKNOWN indicando filtro realmente observado
  * ACL exigida permitió el tráfico y filtro posterior bloqueó -> FAIL
  * Bloqueo en nodo/interfaz/dirección distintos -> UNKNOWN
  * Bloqueo no atribuible (sin metadatos completos de filtro) -> UNKNOWN
  * NO_ROUTE en specific_acl -> UNKNOWN
  * Extracción estructurada real desde objetos Pybatfish (EGRESS_FILTER toma interfaz de salida
    de RoutingStepDetail/ForwardedOutInterface, nunca inputInterface!)
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pandas as pd
from pybatfish.datamodel.flow import (
    EnterInputIfaceStepDetail,
    FilterStepDetail,
    Flow,
    ForwardedOutInterface,
    Hop,
    InboundStepDetail,
    RoutingStepDetail,
    Step,
    Trace,
)

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from nac_validator.cli import main as cli_main
from nac_validator.engine import extract_all_traces
from nac_validator.evaluator import evaluate_policy_on_snapshot
from nac_validator.models import ExpectedAclSpec, PolicySpec, load_validation_config


def _make_pybatfish_flow(
    src_ip: str = "172.16.10.20",
    dst_ip: str = "172.16.40.20",
    proto: str = "TCP",
    dst_port: int | None = 3389,
    ingress_node: str = "host-hq",
) -> Flow:
    return Flow(
        dscp=0,
        dstIp=dst_ip,
        dstPort=dst_port,
        ecn=0,
        fragmentOffset=0,
        icmpCode=None,
        icmpVar=None,
        ingressInterface=None,
        ingressNode=ingress_node,
        ingressVrf="default",
        ipProtocol=proto,
        packetLength="512",
        srcIp=src_ip,
        srcPort=49152 if proto == "TCP" else None,
        tcpFlagsAck=0 if proto == "TCP" else None,
        tcpFlagsCwr=0 if proto == "TCP" else None,
        tcpFlagsEce=0 if proto == "TCP" else None,
        tcpFlagsFin=0 if proto == "TCP" else None,
        tcpFlagsPsh=0 if proto == "TCP" else None,
        tcpFlagsRst=0 if proto == "TCP" else None,
        tcpFlagsSyn=1 if proto == "TCP" else None,
        tcpFlagsUrg=0 if proto == "TCP" else None,
    )


def _make_egress_denied_trace(
    node: str = "gw-branch",
    in_iface: str = "GigabitEthernet0/0",
    out_iface: str = "GigabitEthernet0/2",
    filter_name: str = "ACL_BRANCH_OUT",
    flow_obj: Flow | None = None,
) -> Trace:
    fl = flow_obj or _make_pybatfish_flow()
    hop = Hop(
        node=node,
        steps=[
            Step(EnterInputIfaceStepDetail(inputInterface=in_iface, inputVrf="default"), "RECEIVED"),
            Step(
                RoutingStepDetail(
                    routes=[],
                    forwardingDetail=ForwardedOutInterface(outputInterface=out_iface),
                    arpIp=None,
                    outputInterface=out_iface,
                ),
                "FORWARDED",
            ),
            Step(
                FilterStepDetail(
                    filter=filter_name,
                    filterType="EGRESS_FILTER",
                    inputInterface=in_iface,  # En Batfish, inputInterface es la interfaz de ENTRADA
                    flow=fl,
                ),
                "DENIED",
            ),
        ],
    )
    return Trace(disposition="DENIED_OUT", hops=[hop])


def _make_ingress_denied_trace(
    node: str = "core-a",
    in_iface: str = "GigabitEthernet0/0",
    filter_name: str = "ACL_CORE_UNRELATED",
    flow_obj: Flow | None = None,
) -> Trace:
    fl = flow_obj or _make_pybatfish_flow()
    hop = Hop(
        node=node,
        steps=[
            Step(EnterInputIfaceStepDetail(inputInterface=in_iface, inputVrf="default"), "RECEIVED"),
            Step(
                FilterStepDetail(
                    filter=filter_name,
                    filterType="INGRESS_FILTER",
                    inputInterface=in_iface,
                    flow=fl,
                ),
                "DENIED",
            ),
        ],
    )
    return Trace(disposition="DENIED_IN", hops=[hop])


def _make_accepted_trace(dst_node: str = "host-branch", dst_iface: str = "eth0") -> Trace:
    hop = Hop(
        node=dst_node,
        steps=[
            Step(EnterInputIfaceStepDetail(inputInterface=dst_iface, inputVrf="default"), "RECEIVED"),
            Step(InboundStepDetail(interface=dst_iface), "ACCEPTED"),
        ],
    )
    return Trace(disposition="ACCEPTED", hops=[hop])


class TestM03R3CoverageAndIdentity(unittest.TestCase):
    def setUp(self) -> None:
        self.complete_ok = {"snapshot": "cand", "complete": True, "issues": []}
        self.allow_pol = PolicySpec(
            id="P_ECMP_HTTP",
            description="Allow HTTP",
            start_location="host-hq",
            src_ip="172.16.10.20",
            dst_ip="172.16.40.20",
            protocol="TCP",
            dst_port=80,
            expected_action="allow",
            expected_dst_node="host-branch",
        )
        self.deny_pol = PolicySpec(
            id="P_ECMP_RDP",
            description="Deny RDP",
            start_location="host-hq",
            src_ip="172.16.10.20",
            dst_ip="172.16.40.20",
            protocol="TCP",
            dst_port=3389,
            expected_action="deny",
        )

    def test_r3_truncated_32_of_64_favorable_allow_is_unknown_not_pass(self) -> None:
        fl = _make_pybatfish_flow(dst_port=80)
        traces = [_make_accepted_trace() for _ in range(32)]
        df = pd.DataFrame([{"Flow": fl, "Traces": traces, "TraceCount": 64}])
        bundle = extract_all_traces(df, requested_max_traces=32)

        self.assertEqual(bundle["retrieved_trace_count"], 32)
        self.assertEqual(bundle["available_trace_count"], 64)
        self.assertFalse(bundle["coverage_complete"])
        self.assertIn("TRUNCATED_TRACES", bundle["coverage_issues"])

        res = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertEqual(res["retrieved_trace_count"], 32)
        self.assertEqual(res["available_trace_count"], 64)
        self.assertFalse(res["coverage_complete"])

    def test_r3_truncated_32_of_64_favorable_deny_is_unknown_not_pass(self) -> None:
        fl = _make_pybatfish_flow(dst_port=3389)
        traces = [_make_egress_denied_trace(flow_obj=fl) for _ in range(32)]
        df = pd.DataFrame([{"Flow": fl, "Traces": traces, "TraceCount": 64}])
        bundle = extract_all_traces(df, requested_max_traces=32)

        res = evaluate_policy_on_snapshot(self.deny_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertFalse(res["coverage_complete"])

    def test_r3_complete_64_of_64_is_pass(self) -> None:
        fl = _make_pybatfish_flow(dst_port=80)
        traces = [_make_accepted_trace() for _ in range(64)]
        df = pd.DataFrame([{"Flow": fl, "Traces": traces, "TraceCount": 64}])
        bundle = extract_all_traces(df, requested_max_traces=256)

        self.assertTrue(bundle["coverage_complete"])
        res = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["retrieved_trace_count"], 64)
        self.assertEqual(res["available_trace_count"], 64)

    def test_r3_partial_coverage_with_conclusive_counterexample_allow_is_fail(self) -> None:
        """Con modelo completo e identidad de flujo verificada, 31 ACCEPTED + 1 DENIED_IN en 32/64 -> FAIL."""
        fl = _make_pybatfish_flow(dst_port=80)
        traces = [_make_accepted_trace() for _ in range(31)] + [_make_ingress_denied_trace(flow_obj=fl)]
        df = pd.DataFrame([{"Flow": fl, "Traces": traces, "TraceCount": 64}])
        bundle = extract_all_traces(df, requested_max_traces=32)

        res = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "FAIL")
        self.assertFalse(res["coverage_complete"])
        self.assertIn("evidencia parcial", res["reason"])

    def test_r3_partial_coverage_with_conclusive_counterexample_deny_is_fail(self) -> None:
        fl = _make_pybatfish_flow(dst_port=3389)
        traces = [_make_egress_denied_trace(flow_obj=fl) for _ in range(31)] + [_make_accepted_trace()]
        df = pd.DataFrame([{"Flow": fl, "Traces": traces, "TraceCount": 64}])
        bundle = extract_all_traces(df, requested_max_traces=32)

        res = evaluate_policy_on_snapshot(self.deny_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "FAIL")
        self.assertFalse(res["coverage_complete"])

    def test_r3_missing_trace_count_prevents_pass(self) -> None:
        fl = _make_pybatfish_flow(dst_port=80)
        df_no_col = pd.DataFrame([{"Flow": fl, "Traces": [_make_accepted_trace()]}])
        bundle_no_col = extract_all_traces(df_no_col)
        self.assertIsNone(bundle_no_col["available_trace_count"])
        self.assertIn("MISSING_TRACE_COUNT", bundle_no_col["coverage_issues"])
        res1 = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, bundle_no_col)
        self.assertEqual(res1["status"], "UNKNOWN")

        df_none = pd.DataFrame([{"Flow": fl, "Traces": [_make_accepted_trace()], "TraceCount": None}])
        res2 = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, extract_all_traces(df_none))
        self.assertEqual(res2["status"], "UNKNOWN")

    def test_r3_incoherent_trace_count_always_unknown(self) -> None:
        fl = _make_pybatfish_flow(dst_port=80)
        # retrieved (2) > available (1) -> incoherente -> UNKNOWN incluso con contraejemplo
        df_gt = pd.DataFrame(
            [{"Flow": fl, "Traces": [_make_accepted_trace(), _make_ingress_denied_trace(flow_obj=fl)], "TraceCount": 1}]
        )
        res_gt = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, extract_all_traces(df_gt))
        self.assertEqual(res_gt["status"], "UNKNOWN")
        self.assertIn("INCONSISTENT_TRACE_COUNT", res_gt["coverage_issues"])

        for bad_tc in (-1, True, 2.5, "2"):
            with self.subTest(bad_tc=bad_tc):
                df_bad = pd.DataFrame([{"Flow": fl, "Traces": [_make_accepted_trace()], "TraceCount": bad_tc}])
                res_bad = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, extract_all_traces(df_bad))
                self.assertEqual(res_bad["status"], "UNKNOWN")
                self.assertIn("INVALID_TRACE_COUNT", res_bad["coverage_issues"])

    def test_r3_empty_response_and_empty_traces_is_unknown(self) -> None:
        df_empty = pd.DataFrame(columns=["Flow", "Traces", "TraceCount"])
        res_empty = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, extract_all_traces(df_empty))
        self.assertEqual(res_empty["status"], "UNKNOWN")
        self.assertIn("EMPTY_RESPONSE", res_empty["coverage_issues"])

        fl = _make_pybatfish_flow(dst_port=80)
        df_zero = pd.DataFrame([{"Flow": fl, "Traces": [], "TraceCount": 0}])
        res_zero = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, extract_all_traces(df_zero))
        self.assertEqual(res_zero["status"], "UNKNOWN")

    def test_r3_effective_header_mismatch_is_unknown(self) -> None:
        wrong_fl = _make_pybatfish_flow(dst_ip="172.16.40.99", dst_port=80)
        df = pd.DataFrame([{"Flow": wrong_fl, "Traces": [_make_accepted_trace()], "TraceCount": 1}])
        bundle = extract_all_traces(df)
        self.assertEqual(bundle["effective_headers"][0]["dst_ip"], "172.16.40.99")
        res = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertIn("Identidad del flujo efectiva incoherente", res["reason"])

    def test_r3_expected_dst_node_mismatch_is_fail(self) -> None:
        fl = _make_pybatfish_flow(dst_port=80)
        # Paquete aceptado en gw-branch en lugar de host-branch -> FAIL
        df = pd.DataFrame([{"Flow": fl, "Traces": [_make_accepted_trace(dst_node="gw-branch")], "TraceCount": 1}])
        res = evaluate_policy_on_snapshot(self.allow_pol, self.complete_ok, extract_all_traces(df))
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("Identidad del destino incumplida", res["reason"])
        self.assertEqual(res["observed_final_nodes"], ["gw-branch"])

    def test_r3_max_traces_bounds_validation_json_and_cli(self) -> None:
        base = {
            "inventory": {"required_nodes": ["r1"]},
            "policies": [
                {
                    "id": "P1",
                    "start_location": "r1",
                    "src_ip": "10.0.0.1",
                    "dst_ip": "10.0.0.2",
                    "protocol": "ICMP",
                    "expected_action": "allow",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            for bad_mt in (0, -5, 1025, True, "256", 32.5):
                with self.subTest(max_traces=bad_mt):
                    p = Path(td) / "pol.json"
                    payload = dict(base, max_traces=bad_mt)
                    p.write_text(json.dumps(payload), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_validation_config(p)

            # Límite válido en extremos (1 y 1024)
            for good_mt in (1, 1024):
                p = Path(td) / f"pol_{good_mt}.json"
                p.write_text(json.dumps(dict(base, max_traces=good_mt)), encoding="utf-8")
                self.assertEqual(load_validation_config(p).max_traces, good_mt)

            # CLI --max-traces fuera de rango -> rc=1 sin tocar Batfish
            p_ok = Path(td) / "pol_ok.json"
            p_ok.write_text(json.dumps(base), encoding="utf-8")
            snap = Path(td) / "snap"
            snap.mkdir()
            err = io.StringIO()
            with patch("nac_validator.engine.Session", side_effect=AssertionError("No Session")), redirect_stderr(err):
                rc = cli_main(
                    [
                        "--reference",
                        str(snap),
                        "--candidate",
                        str(snap),
                        "--policy",
                        str(p_ok),
                        "--out-dir",
                        str(Path(td) / "out"),
                        "--max-traces",
                        "5000",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("--max-traces", err.getvalue())


class TestM03R4AclAttribution(unittest.TestCase):
    def setUp(self) -> None:
        self.complete_ok = {"snapshot": "cand", "complete": True, "issues": []}
        self.expected_branch_acl = ExpectedAclSpec(
            node="gw-branch",
            interface="GigabitEthernet0/2",
            filter_name="ACL_BRANCH_OUT",
            direction="out",
        )
        self.specific_deny_pol = PolicySpec(
            id="B3_RDP_DENY",
            description="Bloquear RDP mediante ACL_BRANCH_OUT",
            start_location="host-hq",
            src_ip="172.16.10.20",
            dst_ip="172.16.40.20",
            protocol="TCP",
            dst_port=3389,
            expected_action="deny",
            deny_mode="specific_acl",
            expected_acl=self.expected_branch_acl,
        )
        self.general_deny_pol = PolicySpec(
            id="B3_RDP_GENERAL",
            description="Bloquear RDP mediante ACL_BRANCH_OUT (texto no debe inferir specific_acl)",
            start_location="host-hq",
            src_ip="172.16.10.20",
            dst_ip="172.16.40.20",
            protocol="TCP",
            dst_port=3389,
            expected_action="deny",
        )

    def test_r4_egress_interface_extracted_from_routing_step_not_input_interface(self) -> None:
        """En EGRESS_FILTER, interface debe ser GigabitEthernet0/2 (salida), no GigabitEthernet0/0 (entrada)."""
        fl = _make_pybatfish_flow(dst_port=3389)
        tr = _make_egress_denied_trace(
            node="gw-branch",
            in_iface="GigabitEthernet0/0",
            out_iface="GigabitEthernet0/2",
            filter_name="ACL_BRANCH_OUT",
            flow_obj=fl,
        )
        bundle = extract_all_traces(pd.DataFrame([{"Flow": fl, "Traces": [tr], "TraceCount": 1}]))
        attr = bundle["structured_traces"][0]["deny_attribution"]
        self.assertEqual(attr["node"], "gw-branch")
        self.assertEqual(attr["interface"], "GigabitEthernet0/2")
        self.assertEqual(attr["filter_name"], "ACL_BRANCH_OUT")
        self.assertEqual(attr["direction"], "out")

    def test_r4_specific_acl_correct_block_is_pass(self) -> None:
        fl = _make_pybatfish_flow(dst_port=3389)
        traces = [
            _make_egress_denied_trace(in_iface="GigabitEthernet0/0", flow_obj=fl),
            _make_egress_denied_trace(in_iface="GigabitEthernet0/1", flow_obj=fl),
        ]
        bundle = extract_all_traces(pd.DataFrame([{"Flow": fl, "Traces": traces, "TraceCount": 2}]))
        res = evaluate_policy_on_snapshot(self.specific_deny_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(len(res["observed_deny_filters"]), 1)
        self.assertEqual(res["observed_deny_filters"][0]["filter_name"], "ACL_BRANCH_OUT")

    def test_r4_earlier_unrelated_acl_blocks_returns_unknown_with_observed_filter(self) -> None:
        """Si otra ACL anterior bloquea antes de gw-branch -> UNKNOWN indicando el filtro realmente observado."""
        fl = _make_pybatfish_flow(dst_port=3389)
        traces = [
            _make_ingress_denied_trace(node="core-a", in_iface="GigabitEthernet0/0", filter_name="ACL_CORE_UNRELATED", flow_obj=fl),
            _make_ingress_denied_trace(node="core-b", in_iface="GigabitEthernet0/0", filter_name="ACL_CORE_UNRELATED", flow_obj=fl),
        ]
        bundle = extract_all_traces(pd.DataFrame([{"Flow": fl, "Traces": traces, "TraceCount": 2}]))

        # Con specific_acl -> UNKNOWN nombrando el filtro observado
        res_spec = evaluate_policy_on_snapshot(self.specific_deny_pol, self.complete_ok, bundle)
        self.assertEqual(res_spec["status"], "UNKNOWN")
        self.assertIn("ACL_CORE_UNRELATED", res_spec["reason"])
        self.assertIn("ACL_BRANCH_OUT", res_spec["reason"])
        self.assertEqual({f["node"] for f in res_spec["observed_deny_filters"]}, {"core-a", "core-b"})

        # Con bloqueo general (sin inferir de description) -> PASS
        res_gen = evaluate_policy_on_snapshot(self.general_deny_pol, self.complete_ok, bundle)
        self.assertEqual(res_gen["status"], "PASS")

    def test_r4_expected_acl_permitted_and_later_acl_blocked_is_fail(self) -> None:
        """Si la ACL exigida PERMITIÓ explícitamente el flujo y una ACL posterior bloqueó -> FAIL."""
        fl = _make_pybatfish_flow(dst_port=3389)
        hop_branch = Hop(
            node="gw-branch",
            steps=[
                Step(EnterInputIfaceStepDetail(inputInterface="GigabitEthernet0/0", inputVrf="default"), "RECEIVED"),
                Step(
                    RoutingStepDetail(
                        routes=[],
                        forwardingDetail=ForwardedOutInterface(outputInterface="GigabitEthernet0/2"),
                        arpIp=None,
                        outputInterface="GigabitEthernet0/2",
                    ),
                    "FORWARDED",
                ),
                Step(
                    FilterStepDetail(
                        filter="ACL_BRANCH_OUT",
                        filterType="EGRESS_FILTER",
                        inputInterface="GigabitEthernet0/0",
                        flow=fl,
                    ),
                    "PERMITTED",
                ),
            ],
        )
        hop_host_fw = Hop(
            node="host-branch",
            steps=[
                Step(EnterInputIfaceStepDetail(inputInterface="eth0", inputVrf="default"), "RECEIVED"),
                Step(
                    FilterStepDetail(
                        filter="HOST_IPTABLES",
                        filterType="INGRESS_FILTER",
                        inputInterface="eth0",
                        flow=fl,
                    ),
                    "DENIED",
                ),
            ],
        )
        tr = Trace(disposition="DENIED_IN", hops=[hop_branch, hop_host_fw])
        bundle = extract_all_traces(pd.DataFrame([{"Flow": fl, "Traces": [tr], "TraceCount": 1}]))
        res = evaluate_policy_on_snapshot(self.specific_deny_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "FAIL")
        self.assertIn("PERMITIÓ explícitamente", res["reason"])

    def test_r4_wrong_direction_or_interface_on_same_node_is_unknown(self) -> None:
        fl = _make_pybatfish_flow(dst_port=3389)
        tr_wrong_dir = _make_ingress_denied_trace(
            node="gw-branch", in_iface="GigabitEthernet0/2", filter_name="ACL_BRANCH_OUT", flow_obj=fl
        )
        bundle = extract_all_traces(pd.DataFrame([{"Flow": fl, "Traces": [tr_wrong_dir], "TraceCount": 1}]))
        res = evaluate_policy_on_snapshot(self.specific_deny_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "UNKNOWN")

    def test_r4_unattributable_block_is_unknown(self) -> None:
        """Traza DENIED_OUT sin metadatos estructurados de nodo/interfaz/filtro -> UNKNOWN."""
        bundle = {
            "dispositions": ["DENIED_OUT", "DENIED_OUT"],
            "available_trace_count": 2,
            "coverage_complete": True,
            "effective_headers": [
                {
                    "ingress_node": "host-hq",
                    "src_ip": "172.16.10.20",
                    "dst_ip": "172.16.40.20",
                    "ip_protocol": "TCP",
                    "dst_port": 3389,
                }
            ],
        }
        res = evaluate_policy_on_snapshot(self.specific_deny_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertIn("no atribuible", res["reason"])

    def test_r4_no_route_remains_unknown_in_specific_acl(self) -> None:
        bundle = {
            "dispositions": ["NO_ROUTE"],
            "available_trace_count": 1,
            "coverage_complete": True,
            "effective_headers": [
                {
                    "ingress_node": "host-hq",
                    "src_ip": "172.16.10.20",
                    "dst_ip": "172.16.40.20",
                    "ip_protocol": "TCP",
                    "dst_port": 3389,
                }
            ],
        }
        res = evaluate_policy_on_snapshot(self.specific_deny_pol, self.complete_ok, bundle)
        self.assertEqual(res["status"], "UNKNOWN")

    def test_r4_schema_validation_explicit_policies_and_rejections(self) -> None:
        # Carga limpia de las 3 nuevas variantes explícitas M03
        for pname in (
            "branch_ecmp_specific_acl_policy.json",
            "g2g3_specific_acl_policy.json",
            "lab01_specific_acl_policy.json",
        ):
            cfg = load_validation_config(BASE_DIR / "policies" / pname)
            self.assertGreater(len(cfg.policies), 0)

        # Casos inválidos de esquema R4
        base_pol: dict[str, Any] = {
            "id": "P1",
            "start_location": "r1",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "protocol": "TCP",
            "dst_port": 3389,
            "expected_action": "deny",
        }
        bad_cases = [
            {**base_pol, "expected_action": "allow", "deny_mode": "any_filter"},
            {**base_pol, "deny_mode": "specific_acl"},  # falta expected_acl
            {
                **base_pol,
                "deny_mode": "any_filter",
                "expected_acl": {"node": "r1", "interface": "Gi0/0", "filter_name": "A", "direction": "in"},
            },
            {
                **base_pol,
                "deny_mode": "specific_acl",
                "expected_acl": {"node": "r1", "interface": "r1[Gi0/0]", "filter_name": "A", "direction": "in"},
            },
            {
                **base_pol,
                "deny_mode": "specific_acl",
                "expected_acl": {"node": "r1", "interface": "Gi0/0", "filter_name": "A", "direction": "OUT"},
            },
            {**base_pol, "deny_mode": "unknown_mode"},
        ]
        with tempfile.TemporaryDirectory() as td:
            for idx, pol in enumerate(bad_cases):
                with self.subTest(bad_case=idx):
                    p = Path(td) / f"bad_{idx}.json"
                    p.write_text(
                        json.dumps({"inventory": {"required_nodes": ["r1"]}, "policies": [pol]}),
                        encoding="utf-8",
                    )
                    with self.assertRaises(ValueError):
                        load_validation_config(p)


if __name__ == "__main__":
    unittest.main(verbosity=2)
