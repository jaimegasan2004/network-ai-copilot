"""Hardened immutable read-only evidence store for nac_validator JSON reports (NAC-RD-002).

Hardening improvements over NAC-RD-001:
1. Rejects duplicate JSON keys at parse time (anti-JSON-smuggling).
2. Verifies metadata.deterministic_sha256 against canonical JSON of `result`
   (matching nac_validator.engine.sha256_of_data) to detect on-disk tampering.
3. Enforces strict types (never bool("false") == True; strict int/bool checks).
4. Enforces cross-field consistency between result.summary, result.policies,
   and result.completeness (rejecting forged PASS over FAIL policies, duplicate
   policy IDs, or count mismatches).
5. Fails safely (no unhandled FileNotFoundError) if the source file is deleted
   after load during verify_integrity().
6. Provides strict value matching that rejects Python bool/int equality (True == 1).
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple


IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ACL_TOKEN_RE = re.compile(r"\bACL_[A-Za-z0-9_]+\b")
PATH_TOKEN_RE = re.compile(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?")
VALID_STATUSES = frozenset({"PASS", "FAIL", "UNKNOWN"})
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class ReportSchemaError(ValueError):
    """Raised when an input JSON file is not a valid nac_validator report."""


class ReportIntegrityError(ReportSchemaError):
    """Raised when deterministic_sha256 or cross-field integrity fails."""


@dataclass(frozen=True)
class VerdictEnvelope:
    """Immutable deterministic verdict envelope taken directly from JSON."""

    overall_status: str
    change_verdict: str
    candidate_compliance_status: str
    reference_compliance_status: str
    change_impact_statement: str
    policy_status_counts: Tuple[Tuple[str, int], ...]
    reference_policy_status_counts: Tuple[Tuple[str, int], ...]
    new_regressions: Tuple[str, ...]
    preexisting_violations: Tuple[str, ...]
    remediated_policies: Tuple[str, ...]
    unchanged_compliant: Tuple[str, ...]
    candidate_unknown_policies: Tuple[str, ...]
    reference_unknown_policies: Tuple[str, ...]
    indeterminate_comparisons: Tuple[str, ...]
    reference_complete: bool
    candidate_complete: bool
    has_uncertainties: bool
    has_functional_diff: bool
    engine: str
    engine_version: str
    policy_set_name: str
    reference_snapshot: str
    candidate_snapshot: str
    deterministic_sha256: str
    deterministic_hash_verified: bool
    source_file_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "overall_status": self.overall_status,
            "change_verdict": self.change_verdict,
            "candidate_compliance_status": self.candidate_compliance_status,
            "reference_compliance_status": self.reference_compliance_status,
            "change_impact_statement": self.change_impact_statement,
            "policy_status_counts": dict(self.policy_status_counts),
            "reference_policy_status_counts": dict(self.reference_policy_status_counts),
            "new_regressions": list(self.new_regressions),
            "preexisting_violations": list(self.preexisting_violations),
            "remediated_policies": list(self.remediated_policies),
            "unchanged_compliant": list(self.unchanged_compliant),
            "candidate_unknown_policies": list(self.candidate_unknown_policies),
            "reference_unknown_policies": list(self.reference_unknown_policies),
            "indeterminate_comparisons": list(self.indeterminate_comparisons),
            "reference_complete": self.reference_complete,
            "candidate_complete": self.candidate_complete,
            "has_uncertainties": self.has_uncertainties,
            "has_functional_diff": self.has_functional_diff,
            "engine": self.engine,
            "engine_version": self.engine_version,
            "policy_set_name": self.policy_set_name,
            "reference_snapshot": self.reference_snapshot,
            "candidate_snapshot": self.candidate_snapshot,
            "deterministic_sha256": self.deterministic_sha256,
            "deterministic_hash_verified": self.deterministic_hash_verified,
            "source_file_sha256": self.source_file_sha256,
        }


@dataclass(frozen=True)
class EntityWhitelist:
    """Entities verifiably grounded in structured fields of the JSON report."""

    policy_ids: FrozenSet[str]
    nodes: FrozenSet[str]
    interfaces: FrozenSet[str]
    filters: FrozenSet[str]
    ips: FrozenSet[str]
    ports: FrozenSet[int]
    snapshots: FrozenSet[str]
    dispositions: FrozenSet[str]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_canonical_result_sha256(result_obj: Dict[str, Any]) -> str:
    """Match nac_validator.engine.sha256_of_data(result) exactly."""
    payload = json.dumps(result_obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return _sha256_bytes(payload)


def _reject_duplicate_keys_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ReportSchemaError(f"Clave JSON duplicada detectada (rechazada por seguridad): '{k}'.")
        obj[k] = v
    return obj


def strict_json_loads(raw_text: str) -> Any:
    try:
        return json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys_hook)
    except ReportSchemaError:
        raise
    except json.JSONDecodeError as exc:
        raise ReportSchemaError(f"JSON malformado: {exc}") from exc


def strict_values_match(cited: Any, actual: Any) -> bool:
    """Strict equality preventing Python bool/int confusion (True == 1)."""
    if isinstance(cited, bool) != isinstance(actual, bool):
        return False
    if cited == actual:
        return True
    if isinstance(cited, str) and not isinstance(actual, (dict, list, bool)):
        return cited.strip() == str(actual).strip()
    return False


def _extract_ips_from_text(text: str) -> List[str]:
    if not isinstance(text, str):
        return []
    return IPV4_RE.findall(text)


def _split_node_interface(label: str) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(label, str):
        return None, None
    match = re.match(r"^([^\[\]]+)\[([^\[\]]+)\]$", label.strip())
    if match:
        return match.group(1).strip(), match.group(2).strip()
    return None, None


def _require_optional_bool(mapping: Dict[str, Any], key: str, default: bool, context: str) -> bool:
    if key not in mapping or mapping[key] is None:
        return default
    val = mapping[key]
    if not isinstance(val, bool):
        raise ReportSchemaError(
            f"Campo '{context}.{key}' debe ser booleano estricto (recibido {type(val).__name__}: {val!r})."
        )
    return val


def _require_optional_int(val: Any, context: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ReportSchemaError(
            f"Campo '{context}' debe ser entero no negativo (recibido {type(val).__name__}: {val!r})."
        )
    return val


def _require_optional_str_list(mapping: Dict[str, Any], key: str, context: str) -> Tuple[str, ...]:
    if key not in mapping or mapping[key] is None:
        return ()
    val = mapping[key]
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise ReportSchemaError(f"Campo '{context}.{key}' debe ser una lista de cadenas.")
    return tuple(val)


class EvidenceStore:
    """Read-only, integrity-checked evidence repository over a JSON report."""

    def __init__(
        self,
        raw_report: Dict[str, Any],
        source_path: Optional[Path] = None,
        source_file_sha256: Optional[str] = None,
        verify_deterministic_hash: bool = True,
    ) -> None:
        self._deterministic_hash_verified = self._validate_schema_and_integrity(
            raw_report, verify_deterministic_hash=verify_deterministic_hash
        )
        self._report: Dict[str, Any] = copy.deepcopy(raw_report)
        self._source_path: Optional[Path] = source_path
        if source_file_sha256 is not None:
            self._source_file_sha256 = source_file_sha256
        else:
            canonical = json.dumps(self._report, sort_keys=True, ensure_ascii=False).encode("utf-8")
            self._source_file_sha256 = _sha256_bytes(canonical)

        self._in_memory_sha256 = self._compute_in_memory_sha256()
        self._verdict_envelope = self._build_verdict_envelope()
        self._policy_index: Dict[str, int] = {
            p["id"]: idx for idx, p in enumerate(self._report["result"]["policies"])
        }
        self._whitelist = self._build_whitelist()

    @classmethod
    def from_json_file(
        cls,
        path: Path | str,
        verify_deterministic_hash: bool = True,
    ) -> "EvidenceStore":
        report_path = Path(path).resolve()
        if not report_path.is_file():
            raise FileNotFoundError(f"Informe JSON no encontrado: {report_path}")
        raw_bytes = report_path.read_bytes()
        file_hash = _sha256_bytes(raw_bytes)
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ReportSchemaError(f"Codificación UTF-8 inválida ({report_path.name}): {exc}") from exc
        data = strict_json_loads(text)
        if not isinstance(data, dict):
            raise ReportSchemaError("La raíz del informe JSON debe ser un objeto.")
        return cls(
            data,
            source_path=report_path,
            source_file_sha256=file_hash,
            verify_deterministic_hash=verify_deterministic_hash,
        )

    @staticmethod
    def _validate_schema_and_integrity(
        data: Dict[str, Any], verify_deterministic_hash: bool
    ) -> bool:
        if not isinstance(data, dict):
            raise ReportSchemaError("El informe debe ser un diccionario JSON.")
        for top_key in ("metadata", "result"):
            if top_key not in data or not isinstance(data[top_key], dict):
                raise ReportSchemaError(f"Falta sección obligatoria '{top_key}' en el informe JSON.")

        meta = data["metadata"]
        result = data["result"]
        for key in ("summary", "policies", "completeness", "differential"):
            if key not in result:
                raise ReportSchemaError(f"Falta 'result.{key}' en el informe JSON.")
        if not isinstance(result["summary"], dict):
            raise ReportSchemaError("'result.summary' debe ser un objeto.")
        if not isinstance(result["policies"], list):
            raise ReportSchemaError("'result.policies' debe ser una lista.")
        if not isinstance(result["completeness"], dict):
            raise ReportSchemaError("'result.completeness' debe ser un objeto.")
        if not isinstance(result["differential"], dict):
            raise ReportSchemaError("'result.differential' debe ser un objeto.")

        # Verify deterministic_sha256 integrity and consistency against canonical `result`
        # (Note: SHA-256 verifies integrity/consistency, not cryptographic authenticity.)
        det_hash = meta.get("deterministic_sha256")
        hash_verified = False
        if verify_deterministic_hash:
            if not isinstance(det_hash, str) or not SHA256_HEX_RE.fullmatch(det_hash):
                raise ReportIntegrityError(
                    "Falta 'metadata.deterministic_sha256' válido (64 hex) para verificar integridad del informe."
                )
            computed = compute_canonical_result_sha256(result)
            if computed != det_hash:
                raise ReportIntegrityError(
                    f"Integridad comprometida: metadata.deterministic_sha256 ({det_hash[:16]}...) "
                    f"no coincide con el hash real de 'result' ({computed[:16]}...)."
                )
            hash_verified = True
        elif isinstance(det_hash, str) and SHA256_HEX_RE.fullmatch(det_hash):
            hash_verified = compute_canonical_result_sha256(result) == det_hash

        summary = result["summary"]
        overall = summary.get("overall_status")
        if overall not in VALID_STATUSES:
            raise ReportSchemaError(
                f"'result.summary.overall_status' inválido: {overall!r}. Esperado PASS|FAIL|UNKNOWN."
            )

        # Strict boolean validation
        ref_complete = _require_optional_bool(summary, "reference_complete", True, "result.summary")
        cand_complete = _require_optional_bool(summary, "candidate_complete", True, "result.summary")
        has_uncertainties = _require_optional_bool(summary, "has_uncertainties", False, "result.summary")
        _require_optional_bool(summary, "has_functional_diff", False, "result.summary")

        # Validate policies and detect duplicate policy IDs
        seen_ids = set()
        cand_counts = {"PASS": 0, "FAIL": 0, "UNKNOWN": 0}
        ref_counts = {"PASS": 0, "FAIL": 0, "UNKNOWN": 0}
        for idx, pol in enumerate(result["policies"]):
            if not isinstance(pol, dict) or not isinstance(pol.get("id"), str) or not pol["id"].strip():
                raise ReportSchemaError(f"Política inválida en result.policies[{idx}].")
            pid = pol["id"].strip()
            if pid in seen_ids:
                raise ReportSchemaError(f"ID de política duplicado detectado: '{pid}'.")
            seen_ids.add(pid)
            for side in ("reference", "candidate"):
                if side not in pol or not isinstance(pol[side], dict):
                    raise ReportSchemaError(f"Falta '{side}' en política '{pid}'.")
                st = pol[side].get("status")
                if st not in VALID_STATUSES:
                    raise ReportSchemaError(
                        f"Estado inválido en result.policies[{idx}].{side}.status: {st!r}"
                    )
                if side == "candidate":
                    cand_counts[st] += 1
                else:
                    ref_counts[st] += 1

        # Cross-field consistency: policy_status_counts vs actual policies
        if "policy_status_counts" in summary:
            psc = summary["policy_status_counts"]
            if not isinstance(psc, dict):
                raise ReportSchemaError("'result.summary.policy_status_counts' debe ser un objeto.")
            for k in ("PASS", "FAIL", "UNKNOWN"):
                val = _require_optional_int(psc.get(k, 0), f"result.summary.policy_status_counts.{k}")
                if val != cand_counts[k]:
                    raise ReportIntegrityError(
                        f"Inconsistencia interna: policy_status_counts.{k}={val} pero el recuento real en policies es {cand_counts[k]}."
                    )

        if "reference_policy_status_counts" in summary:
            rpsc = summary["reference_policy_status_counts"]
            if not isinstance(rpsc, dict):
                raise ReportSchemaError("'result.summary.reference_policy_status_counts' debe ser un objeto.")
            for k in ("PASS", "FAIL", "UNKNOWN"):
                val = _require_optional_int(rpsc.get(k, 0), f"result.summary.reference_policy_status_counts.{k}")
                if val != ref_counts[k]:
                    raise ReportIntegrityError(
                        f"Inconsistencia interna: reference_policy_status_counts.{k}={val} pero el recuento real es {ref_counts[k]}."
                    )

        # Cross-field consistency: overall_status vs policies & completeness
        if overall == "PASS":
            if cand_counts["FAIL"] > 0 or cand_counts["UNKNOWN"] > 0 or ref_counts["UNKNOWN"] > 0:
                raise ReportIntegrityError(
                    "Inconsistencia crítica: overall_status=PASS pero existen políticas FAIL o UNKNOWN."
                )
            if not ref_complete or not cand_complete or has_uncertainties:
                raise ReportIntegrityError(
                    "Inconsistencia crítica: overall_status=PASS pero existen incertidumbres o snapshots incompletos."
                )
        elif overall == "FAIL":
            if len(result["policies"]) > 0 and cand_counts["FAIL"] == 0:
                raise ReportIntegrityError(
                    "Inconsistencia interna: overall_status=FAIL sin ninguna política FAIL en candidato."
                )

        # Validate string lists if present
        for list_key in (
            "new_regressions",
            "preexisting_violations",
            "remediated_policies",
            "unchanged_compliant",
            "candidate_unknown_policies",
            "reference_unknown_policies",
            "indeterminate_comparisons",
        ):
            _require_optional_str_list(summary, list_key, "result.summary")

        return hash_verified

    def _compute_in_memory_sha256(self) -> str:
        canonical = json.dumps(self._report, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return _sha256_bytes(canonical)

    def _build_verdict_envelope(self) -> VerdictEnvelope:
        meta = self._report["metadata"]
        res = self._report["result"]
        summary = res["summary"]

        def _counts_tuple(key: str, side: str) -> Tuple[Tuple[str, int], ...]:
            d = summary.get(key)
            if isinstance(d, dict):
                return tuple((k, int(d.get(k, 0))) for k in ("PASS", "FAIL", "UNKNOWN"))
            counts = {"PASS": 0, "FAIL": 0, "UNKNOWN": 0}
            for p in res["policies"]:
                counts[p[side]["status"]] += 1
            return tuple((k, counts[k]) for k in ("PASS", "FAIL", "UNKNOWN"))

        return VerdictEnvelope(
            overall_status=str(summary["overall_status"]),
            change_verdict=str(summary.get("change_verdict", summary["overall_status"])),
            candidate_compliance_status=str(summary.get("candidate_compliance_status", summary["overall_status"])),
            reference_compliance_status=str(summary.get("reference_compliance_status", "UNKNOWN")),
            change_impact_statement=str(summary.get("change_impact_statement", "")),
            policy_status_counts=_counts_tuple("policy_status_counts", "candidate"),
            reference_policy_status_counts=_counts_tuple("reference_policy_status_counts", "reference"),
            new_regressions=_require_optional_str_list(summary, "new_regressions", "result.summary"),
            preexisting_violations=_require_optional_str_list(summary, "preexisting_violations", "result.summary"),
            remediated_policies=_require_optional_str_list(summary, "remediated_policies", "result.summary"),
            unchanged_compliant=_require_optional_str_list(summary, "unchanged_compliant", "result.summary"),
            candidate_unknown_policies=_require_optional_str_list(summary, "candidate_unknown_policies", "result.summary"),
            reference_unknown_policies=_require_optional_str_list(summary, "reference_unknown_policies", "result.summary"),
            indeterminate_comparisons=_require_optional_str_list(summary, "indeterminate_comparisons", "result.summary"),
            reference_complete=_require_optional_bool(summary, "reference_complete", True, "result.summary"),
            candidate_complete=_require_optional_bool(summary, "candidate_complete", True, "result.summary"),
            has_uncertainties=_require_optional_bool(summary, "has_uncertainties", False, "result.summary"),
            has_functional_diff=_require_optional_bool(summary, "has_functional_diff", False, "result.summary"),
            engine=str(meta.get("engine", "nac_validator")),
            engine_version=str(meta.get("engine_version", "unknown")),
            policy_set_name=str(res.get("policy_set_name", "")),
            reference_snapshot=str(res.get("reference_snapshot", "")),
            candidate_snapshot=str(res.get("candidate_snapshot", "")),
            deterministic_sha256=str(meta.get("deterministic_sha256", "")),
            deterministic_hash_verified=self._deterministic_hash_verified,
            source_file_sha256=self._source_file_sha256,
        )

    def _build_whitelist(self) -> EntityWhitelist:
        res = self._report["result"]
        policy_ids = set()
        nodes = set()
        interfaces = set()
        filters = set()
        ips = set()
        ports = set()
        snapshots = set()
        dispositions = set()

        for snap_key in ("reference_snapshot", "candidate_snapshot"):
            val = res.get(snap_key)
            if isinstance(val, str) and val:
                snapshots.add(val)

        comp = res.get("completeness", {})
        for side in ("reference", "candidate"):
            side_comp = comp.get(side, {})
            if not isinstance(side_comp, dict):
                continue
            for n in side_comp.get("present_nodes", []) or []:
                nodes.add(str(n))
            for n in side_comp.get("missing_nodes", []) or []:
                nodes.add(str(n))
            for n in side_comp.get("disconnected_hosts", []) or []:
                nodes.add(str(n))
            for mf in side_comp.get("missing_filters", []) or []:
                if isinstance(mf, dict):
                    if mf.get("node"):
                        nodes.add(str(mf["node"]))
                    if mf.get("interface"):
                        interfaces.add(str(mf["interface"]))
                    if mf.get("filter_name"):
                        filters.add(str(mf["filter_name"]))
                elif isinstance(mf, str):
                    for tok in ACL_TOKEN_RE.findall(mf):
                        filters.add(tok)

        for pol in res.get("policies", []):
            policy_ids.add(pol["id"])
            fspec = pol.get("flow_spec", {}) or {}
            if fspec.get("start_location"):
                nodes.add(str(fspec["start_location"]))
            if fspec.get("expected_dst_node"):
                nodes.add(str(fspec["expected_dst_node"]))
            for ip_field in ("src_ip", "dst_ip"):
                if fspec.get(ip_field):
                    ips.add(str(fspec[ip_field]))
            dst_port = fspec.get("dst_port")
            if isinstance(dst_port, int) and not isinstance(dst_port, bool):
                ports.add(dst_port)

            deny_enf = pol.get("deny_enforcement") or {}
            exp_acl = deny_enf.get("expected_acl") if isinstance(deny_enf, dict) else None
            if isinstance(exp_acl, dict):
                if exp_acl.get("node"):
                    nodes.add(str(exp_acl["node"]))
                if exp_acl.get("interface"):
                    interfaces.add(str(exp_acl["interface"]))
                if exp_acl.get("filter_name"):
                    filters.add(str(exp_acl["filter_name"]))

            for side in ("reference", "candidate"):
                sdata = pol.get(side, {}) or {}
                for d in sdata.get("dispositions", []) or []:
                    dispositions.add(str(d))
                for n in sdata.get("observed_final_nodes", []) or []:
                    nodes.add(str(n))
                for hdr in sdata.get("effective_headers", []) or []:
                    if not isinstance(hdr, dict):
                        continue
                    if hdr.get("ingress_node"):
                        nodes.add(str(hdr["ingress_node"]))
                    if hdr.get("ingress_interface"):
                        interfaces.add(str(hdr["ingress_interface"]))
                    for ip_k in ("src_ip", "dst_ip"):
                        if hdr.get(ip_k):
                            ips.add(str(hdr[ip_k]))
                    for p_k in ("src_port", "dst_port"):
                        pv = hdr.get(p_k)
                        if isinstance(pv, int) and not isinstance(pv, bool):
                            ports.add(pv)
                for flt in sdata.get("observed_deny_filters", []) or []:
                    if not isinstance(flt, dict):
                        continue
                    if flt.get("node"):
                        nodes.add(str(flt["node"]))
                    if flt.get("interface"):
                        interfaces.add(str(flt["interface"]))
                    if flt.get("filter_name"):
                        filters.add(str(flt["filter_name"]))

            ev = pol.get("evidence", {}) or {}
            for flows_key in ("reference_flows", "candidate_flows"):
                for flow_entry in ev.get(flows_key, []) or []:
                    if not isinstance(flow_entry, dict):
                        continue
                    for ip_str in _extract_ips_from_text(flow_entry.get("flow_str", "")):
                        ips.add(ip_str)
                    for tr in flow_entry.get("traces", []) or []:
                        if not isinstance(tr, dict):
                            continue
                        if tr.get("disposition"):
                            dispositions.add(str(tr["disposition"]))
                        for h in tr.get("hops", []) or []:
                            nodes.add(str(h))
                        if tr.get("final_node"):
                            nodes.add(str(tr["final_node"]))
                        if tr.get("final_interface"):
                            interfaces.add(str(tr["final_interface"]))
                        da = tr.get("deny_attribution")
                        if isinstance(da, dict):
                            if da.get("node"):
                                nodes.add(str(da["node"]))
                            if da.get("interface"):
                                interfaces.add(str(da["interface"]))
                            if da.get("filter_name"):
                                filters.add(str(da["filter_name"]))
                        for pf in tr.get("permitted_filters", []) or []:
                            if isinstance(pf, dict):
                                if pf.get("node"):
                                    nodes.add(str(pf["node"]))
                                if pf.get("interface"):
                                    interfaces.add(str(pf["interface"]))
                                if pf.get("filter_name"):
                                    filters.add(str(pf["filter_name"]))
                        for ip_str in _extract_ips_from_text(tr.get("text", "")):
                            ips.add(ip_str)

        diff = res.get("differential", {}) or {}
        cf = diff.get("compare_filters", {}) or {}
        if isinstance(cf.get("details"), str):
            for tok in ACL_TOKEN_RE.findall(cf["details"]):
                filters.add(tok)
        for row in cf.get("rows", []) or []:
            if not isinstance(row, dict):
                continue
            if row.get("Node"):
                nodes.add(str(row["Node"]))
            if row.get("Filter_Name"):
                filters.add(str(row["Filter_Name"]))
            for content_key in ("Line_Content", "Reference_Line_Content"):
                for ip_str in _extract_ips_from_text(str(row.get(content_key, ""))):
                    ips.add(ip_str)

        rd = diff.get("routes_differential", {}) or {}
        for row in rd.get("rows", []) or []:
            if not isinstance(row, dict):
                continue
            if row.get("Node"):
                nodes.add(str(row["Node"]))
            for v in row.values():
                for ip_str in _extract_ips_from_text(str(v)):
                    ips.add(ip_str)

        ipd = diff.get("interface_properties_differential", {}) or {}
        for ch in ipd.get("filter_attachment_changes", []) or []:
            if not isinstance(ch, dict):
                continue
            node_name, iface_name = _split_node_interface(str(ch.get("interface", "")))
            if node_name:
                nodes.add(node_name)
            if iface_name:
                interfaces.add(iface_name)
            for fk in ("reference_filter", "candidate_filter"):
                if ch.get(fk):
                    filters.add(str(ch[fk]))
        for ch in ipd.get("functional_interface_changes", []) or []:
            if isinstance(ch, dict):
                node_name, iface_name = _split_node_interface(str(ch.get("interface", "")))
                if node_name:
                    nodes.add(node_name)
                if iface_name:
                    interfaces.add(iface_name)

        return EntityWhitelist(
            policy_ids=frozenset(policy_ids),
            nodes=frozenset(nodes),
            interfaces=frozenset(interfaces),
            filters=frozenset(filters),
            ips=frozenset(ips),
            ports=frozenset(ports),
            snapshots=frozenset(snapshots),
            dispositions=frozenset(dispositions),
        )

    @property
    def verdict_envelope(self) -> VerdictEnvelope:
        return self._verdict_envelope

    @property
    def whitelist(self) -> EntityWhitelist:
        return self._whitelist

    @property
    def source_path(self) -> Optional[Path]:
        return self._source_path

    @property
    def source_file_sha256(self) -> str:
        return self._source_file_sha256

    def verify_integrity(self) -> Dict[str, Any]:
        """Confirm neither in-memory report nor source file on disk changed (never crashes)."""
        in_memory_ok = self._compute_in_memory_sha256() == self._in_memory_sha256
        file_ok: bool = True
        file_missing_or_unreadable = False
        if self._source_path is not None:
            try:
                current_hash = _sha256_bytes(self._source_path.read_bytes())
                file_ok = current_hash == self._source_file_sha256
            except OSError:
                file_ok = False
                file_missing_or_unreadable = True
        return {
            "in_memory_unchanged": in_memory_ok,
            "source_file_unchanged": file_ok,
            "source_file_missing_or_unreadable": file_missing_or_unreadable,
            "deterministic_hash_verified": self._deterministic_hash_verified,
            "source_file_sha256": self._source_file_sha256,
        }

    def resolve_path(self, json_path: str) -> Tuple[bool, Any]:
        """Resolve a dotted/indexed path like 'result.policies[1].candidate.status'."""
        if not isinstance(json_path, str) or not json_path.strip():
            return False, None
        current: Any = self._report
        segments = json_path.strip().split(".")
        for seg in segments:
            match = PATH_TOKEN_RE.fullmatch(seg)
            if not match:
                return False, None
            key, idx_str = match.group(1), match.group(2)
            if not isinstance(current, dict) or key not in current:
                return False, None
            current = current[key]
            if idx_str is not None:
                idx = int(idx_str)
                if not isinstance(current, list) or idx < 0 or idx >= len(current):
                    return False, None
                current = current[idx]
        return True, copy.deepcopy(current)

    def get_report_copy(self) -> Dict[str, Any]:
        return copy.deepcopy(self._report)

    def get_policy_index(self, policy_id: str) -> Optional[int]:
        return self._policy_index.get(policy_id)

    def get_policy(self, policy_id: str) -> Optional[Dict[str, Any]]:
        idx = self._policy_index.get(policy_id)
        if idx is None:
            return None
        return copy.deepcopy(self._report["result"]["policies"][idx])

    def list_policies(self) -> List[Tuple[int, Dict[str, Any]]]:
        return [
            (idx, copy.deepcopy(pol))
            for idx, pol in enumerate(self._report["result"]["policies"])
        ]

    def get_completeness(self) -> Dict[str, Any]:
        return copy.deepcopy(self._report["result"]["completeness"])

    def get_differential(self) -> Dict[str, Any]:
        return copy.deepcopy(self._report["result"]["differential"])

    def get_summary(self) -> Dict[str, Any]:
        return copy.deepcopy(self._report["result"]["summary"])

    def get_metadata(self) -> Dict[str, Any]:
        return copy.deepcopy(self._report["metadata"])

    def get_versions(self) -> Dict[str, Any]:
        return copy.deepcopy(self._report["result"].get("versions", {}))
