"""
NAC-MVP-M02 — Pruebas unitarias y de regresión para las correcciones R1 y R2.

Cubre:
- Regresión R1: separación de etiquetas descriptivas e identificadores internos únicos,
  aislamiento por ejecución (red y snapshots efímeros + limpieza), exclusión de IDs
  efímeros del hash determinista (dos ejecuciones consecutivas -> mismo SHA-256).
- Regresión R2: >= 18 casos de entradas JSON inválidas rechazadas sin conversiones
  silenciosas (claves duplicadas/desconocidas, tipos, IDs, IPv4, solo TCP/ICMP,
  puertos TCP 1..65535 y prohibición de puerto en ICMP, booleanos reales, listas,
  inventarios y consistencia).
- Prueba explícita de rechazo temprano ANTES de consultar Batfish (0 llamadas a Session).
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

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from nac_validator.cli import main as cli_main
from nac_validator.engine import validate_change
from nac_validator.models import (
    CompletenessRules,
    InventorySpec,
    PolicySpec,
    ValidationConfig,
    load_validation_config,
)


class _FakeAnswer:
    def __init__(self, df: pd.DataFrame) -> None:
        self._df = df

    def frame(self) -> pd.DataFrame:
        return self._df


class _FakeQuestion:
    def __init__(self, df_fn: Any) -> None:
        self._df_fn = df_fn

    def answer(self, **kwargs: Any) -> _FakeAnswer:
        return _FakeAnswer(self._df_fn(**kwargs))


class _FakeTraceObj:
    def __init__(self, disposition: str, text: str) -> None:
        self.disposition = disposition
        self._text = text

    def __str__(self) -> str:
        return self._text


class _FakeIsolatedSession:
    """Mock de Session que verifica aislamiento real de redes y snapshots."""

    def __init__(self) -> None:
        self.networks: dict[str, dict[str, str]] = {}
        self.deleted_networks: list[str] = []
        self.init_calls: list[tuple[str, str, str, bool]] = []
        self.current_network: str | None = None
        self.current_snapshot: str | None = None
        self.q = self._build_questions()

    def get_component_versions(self) -> dict[str, str]:
        return {"Batfish": "mock", "api_version": "0.0.0"}

    def set_network(self, name: str) -> None:
        self.current_network = name
        self.networks.setdefault(name, {})

    def delete_network(self, name: str) -> None:
        self.deleted_networks.append(name)
        self.networks.pop(name, None)

    def init_snapshot(self, path: str, name: str, overwrite: bool = False) -> str:
        assert self.current_network is not None
        snaps = self.networks[self.current_network]
        if not overwrite and name in snaps:
            raise ValueError(f"Colisión de snapshot en red {self.current_network}: {name}")
        snaps[name] = path
        self.init_calls.append((self.current_network, path, name, overwrite))
        self.current_snapshot = name
        return name

    def set_snapshot(self, name: str) -> None:
        self.current_snapshot = name

    def _build_questions(self) -> Any:
        session = self

        class Q:
            def fileParseStatus(self) -> _FakeQuestion:
                return _FakeQuestion(
                    lambda **_: pd.DataFrame(
                        [{"File_Name": "configs/r1.cfg", "Status": "PASSED", "File_Format": "CISCO_IOS"}]
                    )
                )

            def parseWarning(self) -> _FakeQuestion:
                return _FakeQuestion(lambda **_: pd.DataFrame())

            def initIssues(self) -> _FakeQuestion:
                return _FakeQuestion(lambda **_: pd.DataFrame())

            def undefinedReferences(self) -> _FakeQuestion:
                return _FakeQuestion(lambda **_: pd.DataFrame())

            def nodeProperties(self) -> _FakeQuestion:
                def _fn(**_: Any) -> pd.DataFrame:
                    assert session.current_network is not None
                    assert session.current_snapshot is not None
                    snap_path = session.networks[session.current_network][session.current_snapshot]
                    if "incomplete_ref" in snap_path:
                        return pd.DataFrame([])  # falta nodo obligatorio r1 en referencia
                    return pd.DataFrame([{"Node": "r1", "Configuration_Format": "CISCO_IOS", "Interfaces": []}])

                return _FakeQuestion(_fn)

            def interfaceProperties(self) -> _FakeQuestion:
                return _FakeQuestion(lambda **_: pd.DataFrame())

            def layer3Edges(self) -> _FakeQuestion:
                return _FakeQuestion(lambda **_: pd.DataFrame())

            def ospfSessionCompatibility(self) -> _FakeQuestion:
                return _FakeQuestion(lambda **_: pd.DataFrame())

            def routes(self) -> _FakeQuestion:
                return _FakeQuestion(lambda **_: pd.DataFrame())

            def traceroute(self, **kwargs: Any) -> _FakeQuestion:
                def _fn(**_: Any) -> pd.DataFrame:
                    assert session.current_network is not None
                    assert session.current_snapshot is not None
                    snap_path = session.networks[session.current_network][session.current_snapshot]
                    disp = "DENIED_IN" if "after" in snap_path else "ACCEPTED"
                    return pd.DataFrame(
                        [
                            {
                                "Flow": {
                                    "ingress_node": "r1",
                                    "src_ip": "10.0.0.1",
                                    "dst_ip": "10.0.0.2",
                                    "ip_protocol": "TCP",
                                    "dst_port": 443,
                                },
                                "Traces": [_FakeTraceObj(disp, disp)],
                                "TraceCount": 1,
                            }
                        ]
                    )

                return _FakeQuestion(_fn)

            def differentialReachability(self, **kwargs: Any) -> _FakeQuestion:
                return _FakeQuestion(lambda **_: pd.DataFrame())

            def compareFilters(self, **kwargs: Any) -> _FakeQuestion:
                return _FakeQuestion(lambda **_: pd.DataFrame())

        return Q()


class _ExplodingSession:
    """Session espía que falla el test si recibe CUALQUIER llamada a Batfish."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"No debía consultarse Batfish antes de validar entradas (llamada a '{name}').")


class TestM02R1SnapshotIsolation(unittest.TestCase):
    def _make_valid_config(self) -> ValidationConfig:
        return ValidationConfig(
            name="r1_regression_test",
            description="Test aislamiento R1",
            inventory=InventorySpec(required_nodes=("r1",)),
            completeness_rules=CompletenessRules(),
            policies=(
                PolicySpec(
                    id="P1_HTTPS",
                    description="Allow HTTPS",
                    start_location="r1",
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.2",
                    protocol="TCP",
                    dst_port=443,
                    expected_action="allow",
                ),
            ),
        )

    def test_r1_same_basename_no_collision_and_correct_regression_verdict(self) -> None:
        """
        Regresión R1: dos carpetas distintas con idéntico nombre base ('before/snapshot'
        y 'after/snapshot') reciben identificadores internos distintos, sin sobrescritura,
        conservan las etiquetas descriptivas y clasifican correctamente FAIL_NEW_REGRESSION.
        """
        with tempfile.TemporaryDirectory() as td:
            ref_dir = Path(td) / "before" / "snapshot"
            cand_dir = Path(td) / "after" / "snapshot"
            ref_dir.mkdir(parents=True)
            cand_dir.mkdir(parents=True)

            fake_bf = _FakeIsolatedSession()
            report = validate_change(ref_dir, cand_dir, self._make_valid_config(), session=fake_bf)  # type: ignore[arg-type]

            self.assertEqual(len(fake_bf.init_calls), 2)
            net_ref, _, id_ref, ow_ref = fake_bf.init_calls[0]
            net_cand, _, id_cand, ow_cand = fake_bf.init_calls[1]
            self.assertEqual(net_ref, net_cand)
            self.assertNotEqual(id_ref, id_cand)
            self.assertTrue(id_ref.startswith("ref__snapshot__"))
            self.assertTrue(id_cand.startswith("cand__snapshot__"))
            self.assertFalse(ow_ref)
            self.assertFalse(ow_cand)
            # Limpieza de red efímera al finalizar
            self.assertEqual(fake_bf.deleted_networks, [net_ref])
            self.assertEqual(fake_bf.networks, {})

            # Etiquetas descriptivas limpias (sin UUID) y veredicto correcto
            self.assertEqual(report["result"]["reference_snapshot"], "snapshot")
            self.assertEqual(report["result"]["candidate_snapshot"], "snapshot")
            self.assertEqual(report["result"]["policies"][0]["reference"]["status"], "PASS")
            self.assertEqual(report["result"]["policies"][0]["candidate"]["status"], "FAIL")
            self.assertEqual(report["result"]["policies"][0]["change_classification"], "NEW_REGRESSION")
            self.assertEqual(report["result"]["summary"]["change_verdict"], "FAIL_NEW_REGRESSION")

    def test_r1_consecutive_runs_isolate_ids_and_preserve_deterministic_sha256(self) -> None:
        """
        Dos ejecuciones consecutivas con idénticas entradas generan distintos run_id /
        batfish_network_id / snapshot_ids en metadata, pero el mismo deterministic_sha256.
        """
        with tempfile.TemporaryDirectory() as td:
            ref_dir = Path(td) / "before" / "current"
            cand_dir = Path(td) / "after" / "current"
            ref_dir.mkdir(parents=True)
            cand_dir.mkdir(parents=True)

            fake_bf = _FakeIsolatedSession()
            cfg = self._make_valid_config()
            r1 = validate_change(ref_dir, cand_dir, cfg, session=fake_bf)  # type: ignore[arg-type]
            r2 = validate_change(ref_dir, cand_dir, cfg, session=fake_bf)  # type: ignore[arg-type]

            # Identificadores efímeros distintos entre ejecuciones
            self.assertNotEqual(r1["metadata"]["run_id"], r2["metadata"]["run_id"])
            self.assertNotEqual(r1["metadata"]["batfish_network_id"], r2["metadata"]["batfish_network_id"])
            self.assertNotEqual(r1["metadata"]["reference_snapshot_id"], r2["metadata"]["reference_snapshot_id"])
            self.assertNotEqual(r1["metadata"]["candidate_snapshot_id"], r2["metadata"]["candidate_snapshot_id"])

            # Contenido determinista y SHA-256 100 % idénticos
            self.assertEqual(r1["result"], r2["result"])
            self.assertEqual(r1["metadata"]["deterministic_sha256"], r2["metadata"]["deterministic_sha256"])

    def test_r1b_same_basename_incomplete_reference_yields_unknown_not_false_pass(self) -> None:
        """
        Regresión R1-B: si la referencia es incompleta ('incomplete_ref/current') y
        el candidato es válido ('valid_cand/current') compartiendo nombre base 'current',
        NO hay sobrescritura y el motor emite UNKNOWN_INCOMPLETE_REFERENCE (sin falso PASS).
        """
        with tempfile.TemporaryDirectory() as td:
            ref_dir = Path(td) / "incomplete_ref" / "current"
            cand_dir = Path(td) / "valid_cand" / "current"
            ref_dir.mkdir(parents=True)
            cand_dir.mkdir(parents=True)

            fake_bf = _FakeIsolatedSession()
            report = validate_change(ref_dir, cand_dir, self._make_valid_config(), session=fake_bf)  # type: ignore[arg-type]

            self.assertEqual(report["result"]["reference_snapshot"], "current")
            self.assertEqual(report["result"]["candidate_snapshot"], "current")
            self.assertNotEqual(
                report["metadata"]["reference_snapshot_id"], report["metadata"]["candidate_snapshot_id"]
            )
            self.assertFalse(report["result"]["summary"]["reference_complete"])
            self.assertTrue(report["result"]["summary"]["candidate_complete"])
            self.assertEqual(report["result"]["summary"]["overall_status"], "UNKNOWN")
            self.assertEqual(report["result"]["summary"]["change_verdict"], "UNKNOWN_INCOMPLETE_REFERENCE")


class TestM02R2StrictInputValidation(unittest.TestCase):
    def _base_valid_dict(self) -> dict[str, Any]:
        return {
            "name": "valid_policy",
            "description": "Política válida de referencia",
            "inventory": {
                "required_nodes": ["r1", "host-a", "host-b"],
                "required_connected_hosts": ["host-a", "host-b"],
                "required_filters": [
                    {"interface": "r1[GigabitEthernet0/0]", "filter_name": "ACL_IN", "direction": "in"}
                ],
            },
            "completeness_rules": {
                "fail_on_parse_errors": True,
                "fail_on_parse_warnings": True,
                "fail_on_init_issues": True,
                "fail_on_undefined_references": True,
                "ignored_parse_warning_substrings": [],
            },
            "differential_options": {
                "compare_filter_nodes": ["r1"],
                "compare_filter_names": ["ACL_IN"],
            },
            "policies": [
                {
                    "id": "P1_TCP",
                    "description": "Allow HTTPS",
                    "category": "connectivity",
                    "start_location": "host-a",
                    "src_ip": "10.1.1.10",
                    "dst_ip": "10.2.2.10",
                    "protocol": "TCP",
                    "dst_port": 443,
                    "expected_action": "allow",
                },
                {
                    "id": "P2_ICMP",
                    "description": "Allow Ping",
                    "category": "diagnostics",
                    "start_location": "host-a",
                    "src_ip": "10.1.1.10",
                    "dst_ip": "10.2.2.10",
                    "protocol": "ICMP",
                    "dst_port": None,
                    "expected_action": "allow",
                },
            ],
        }

    def _write_raw(self, raw_text: str) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        p = Path(td.name) / "policy.json"
        p.write_text(raw_text, encoding="utf-8")
        return p

    def _write_json(self, obj: Any) -> Path:
        return self._write_raw(json.dumps(obj))

    def test_valid_existing_project_policies_load_cleanly(self) -> None:
        """Todas las políticas válidas existentes de NAC-0003 y LAB-01 cargan sin errores."""
        policy_files = [
            BASE_DIR / "policies" / "g2g3_standard.json",
            BASE_DIR / "policies" / "g2g3_alternate_allow_telnet.json",
            BASE_DIR / "policies" / "branch_ecmp_policy.json",
            BASE_DIR / "policies" / "lab01_specific_acl_policy.json",
        ]
        for pf in policy_files:
            with self.subTest(policy=pf.name):
                cfg = load_validation_config(pf)
                self.assertGreater(len(cfg.policies), 0)

    # --- 18 casos explícitos de entradas inválidas (mínimo exigido: 13) ---

    def test_r2_case01_malformed_json_syntax(self) -> None:
        p = self._write_raw('{"inventory": {"required_nodes": ["r1"],}')
        with self.assertRaisesRegex(ValueError, "JSON sintácticamente inválido"):
            load_validation_config(p)

    def test_r2_case02_duplicate_json_keys(self) -> None:
        raw = """
        {
          "inventory": {"required_nodes": ["r1"]},
          "policies": [{
            "id": "P1",
            "start_location": "r1",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "protocol": "TCP",
            "protocol": "ICMP",
            "expected_action": "allow"
          }]
        }
        """
        with self.assertRaisesRegex(ValueError, "duplicada"):
            load_validation_config(self._write_raw(raw))

    def test_r2_case03_unknown_root_and_nested_keys(self) -> None:
        d1 = self._base_valid_dict()
        d1["extra_root_key"] = 123
        with self.assertRaisesRegex(ValueError, "desconocida"):
            load_validation_config(self._write_json(d1))

        d2 = self._base_valid_dict()
        d2["completeness_rules"]["fail_on_parse_warning"] = False  # errata sin 's'
        with self.assertRaisesRegex(ValueError, "desconocida"):
            load_validation_config(self._write_json(d2))

        d3 = self._base_valid_dict()
        d3["policies"][0]["source_port"] = 12345
        with self.assertRaisesRegex(ValueError, "desconocida"):
            load_validation_config(self._write_json(d3))

    def test_r2_case04_root_not_object(self) -> None:
        with self.assertRaisesRegex(ValueError, "objeto JSON"):
            load_validation_config(self._write_json(["not", "a", "dict"]))

    def test_r2_case05_missing_required_sections_and_fields(self) -> None:
        d1 = self._base_valid_dict()
        del d1["inventory"]
        with self.assertRaisesRegex(ValueError, "inventory"):
            load_validation_config(self._write_json(d1))

        d2 = self._base_valid_dict()
        del d2["policies"][0]["src_ip"]
        with self.assertRaisesRegex(ValueError, "src_ip"):
            load_validation_config(self._write_json(d2))

    def test_r2_case06_null_or_wrong_type_containers_raise_valueerror_not_attributeerror(self) -> None:
        d = self._base_valid_dict()
        d["inventory"] = None
        with self.assertRaises(ValueError):
            load_validation_config(self._write_json(d))

    def test_r2_case07_string_instead_of_list_rejected(self) -> None:
        for section, key in (
            ("inventory", "required_nodes"),
            ("inventory", "required_connected_hosts"),
            ("completeness_rules", "ignored_parse_warning_substrings"),
            ("differential_options", "compare_filter_nodes"),
            ("differential_options", "compare_filter_names"),
        ):
            with self.subTest(section=section, key=key):
                d = self._base_valid_dict()
                d[section][key] = "r1"
                with self.assertRaisesRegex(ValueError, "lista JSON"):
                    load_validation_config(self._write_json(d))

    def test_r2_case08_duplicate_or_empty_nodes_rejected(self) -> None:
        d1 = self._base_valid_dict()
        d1["inventory"]["required_nodes"] = ["r1", "r1"]
        with self.assertRaisesRegex(ValueError, "duplicado"):
            load_validation_config(self._write_json(d1))

        d2 = self._base_valid_dict()
        d2["inventory"]["required_nodes"] = ["r1", "   "]
        with self.assertRaisesRegex(ValueError, "vacío"):
            load_validation_config(self._write_json(d2))

    def test_r2_case09_connected_host_not_in_required_nodes_rejected(self) -> None:
        d = self._base_valid_dict()
        d["inventory"]["required_connected_hosts"] = ["host-fantasma"]
        with self.assertRaisesRegex(ValueError, "required_nodes"):
            load_validation_config(self._write_json(d))

    def test_r2_case10_invalid_required_filter_format_and_direction(self) -> None:
        d1 = self._base_valid_dict()
        d1["inventory"]["required_filters"][0]["interface"] = "r1-Gi0/0"  # sin formato nodo[interfaz]
        with self.assertRaisesRegex(ValueError, r"nodo\[interfaz\]"):
            load_validation_config(self._write_json(d1))

        d2 = self._base_valid_dict()
        d2["inventory"]["required_filters"][0]["direction"] = "IN"  # no conversión silenciosa
        with self.assertRaisesRegex(ValueError, "direction"):
            load_validation_config(self._write_json(d2))

    def test_r2_case11_invalid_and_duplicate_policy_ids(self) -> None:
        for bad_id in ("", " P1", "P1 con espacios", 123, True):
            with self.subTest(bad_id=bad_id):
                d = self._base_valid_dict()
                d["policies"][0]["id"] = bad_id
                with self.assertRaises(ValueError):
                    load_validation_config(self._write_json(d))

        d_dup = self._base_valid_dict()
        d_dup["policies"][1]["id"] = d_dup["policies"][0]["id"]
        with self.assertRaisesRegex(ValueError, "duplicado"):
            load_validation_config(self._write_json(d_dup))

    def test_r2_case12_invalid_ipv4_addresses(self) -> None:
        for bad_ip in ("999.999.999.999", "not-an-ip", "10.1.1.0/24", "::1", "", " 10.1.1.10", 12345):
            with self.subTest(bad_ip=bad_ip):
                d = self._base_valid_dict()
                d["policies"][0]["src_ip"] = bad_ip
                with self.assertRaises(ValueError):
                    load_validation_config(self._write_json(d))

    def test_r2_case13_unsupported_or_non_canonical_protocols_including_udp(self) -> None:
        """El alcance garantizado del MVP comprende exclusivamente TCP e ICMP (UDP rechazado)."""
        for bad_proto in ("UDP", "FOOBAR", "GRE", "tcp", "icmp", "", 6):
            with self.subTest(protocol=bad_proto):
                d = self._base_valid_dict()
                d["policies"][0]["protocol"] = bad_proto
                with self.assertRaisesRegex(ValueError, "protocol"):
                    load_validation_config(self._write_json(d))

    def test_r2_case14_invalid_tcp_ports_range_and_type(self) -> None:
        for bad_port in (None, 0, -1, 65536, 70000, True, False, "443", 443.0):
            with self.subTest(dst_port=bad_port):
                d = self._base_valid_dict()
                d["policies"][0]["dst_port"] = bad_port
                with self.assertRaisesRegex(ValueError, "dst_port"):
                    load_validation_config(self._write_json(d))

    def test_r2_case15_icmp_with_port_rejected(self) -> None:
        for bad_port in (8, 0, "80", True):
            with self.subTest(icmp_port=bad_port):
                d = self._base_valid_dict()
                d["policies"][1]["dst_port"] = bad_port
                with self.assertRaisesRegex(ValueError, "ICMP"):
                    load_validation_config(self._write_json(d))

    def test_r2_case16_non_real_booleans_in_completeness_rules_rejected(self) -> None:
        for bad_bool in ("false", "true", 0, 1, None):
            with self.subTest(bad_bool=bad_bool):
                d = self._base_valid_dict()
                d["completeness_rules"]["fail_on_parse_warnings"] = bad_bool
                with self.assertRaisesRegex(ValueError, "booleano real"):
                    load_validation_config(self._write_json(d))

    def test_r2_case17_invalid_expected_action_rejected(self) -> None:
        for bad_action in ("permit", "ALLOW", "DENY", "", True):
            with self.subTest(expected_action=bad_action):
                d = self._base_valid_dict()
                d["policies"][0]["expected_action"] = bad_action
                with self.assertRaisesRegex(ValueError, "expected_action"):
                    load_validation_config(self._write_json(d))

    def test_r2_case18_empty_or_non_list_policies_rejected(self) -> None:
        for bad_pols in ([], None, "P1", {}):
            with self.subTest(policies=bad_pols):
                d = self._base_valid_dict()
                d["policies"] = bad_pols
                with self.assertRaisesRegex(ValueError, "policies"):
                    load_validation_config(self._write_json(d))

    # --- Prueba de rechazo ANTES de cualquier consulta a Batfish ---

    def test_r2_rejected_before_any_batfish_call_in_validate_change(self) -> None:
        """Un ValidationConfig inválido o rutas inexistentes fallan antes de tocar Session."""
        bad_cfg = ValidationConfig(
            name="bad_runtime",
            description="",
            inventory=InventorySpec(required_nodes=("r1",)),
            completeness_rules=CompletenessRules(),
            policies=(
                PolicySpec(
                    id="P_UDP",
                    description="UDP fuera de MVP",
                    start_location="r1",
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.2",
                    protocol="UDP",
                    dst_port=53,
                    expected_action="allow",
                ),
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            with self.assertRaisesRegex(ValueError, "protocol"):
                validate_change(d, d, bad_cfg, session=_ExplodingSession())  # type: ignore[arg-type]

        # Ruta inexistente también falla antes de tocar Batfish
        valid_cfg = load_validation_config(BASE_DIR / "policies" / "g2g3_standard.json")
        with self.assertRaises(FileNotFoundError):
            validate_change(Path("ruta_inexistente_ref"), Path("ruta_inexistente_cand"), valid_cfg, session=_ExplodingSession())  # type: ignore[arg-type]

    def test_r2_cli_rejects_invalid_json_before_instantiating_batfish_session(self) -> None:
        """La CLI devuelve código 1 y nunca instancia Session si el JSON es inválido."""
        bad_policy = self._write_json(
            {
                "inventory": {"required_nodes": "r1"},  # string en lugar de lista
                "policies": [],
            }
        )
        with tempfile.TemporaryDirectory() as td:
            snap = Path(td) / "snap"
            out = Path(td) / "out"
            snap.mkdir()
            err_buf = io.StringIO()
            with patch("nac_validator.engine.Session", side_effect=AssertionError("No debía abrir Session")), redirect_stderr(err_buf):
                rc = cli_main(
                    [
                        "--reference",
                        str(snap),
                        "--candidate",
                        str(snap),
                        "--policy",
                        str(bad_policy),
                        "--out-dir",
                        str(out),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("[ERROR DE ENTRADA]", err_buf.getvalue())
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
