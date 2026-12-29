"""
Modelos de datos y cargador/validador estricto del archivo JSON de inventario y políticas.

Incluye:
- R2 (NAC-MVP-M02): validación estricta sin conversiones silenciosas, claves duplicadas
  o desconocidas, IPv4 estrictas, booleanos reales y alcance garantizado TCP/ICMP.
- R3 (NAC-MVP-M03): límite acotado y configurable `max_traces` (1..1024, por defecto 256)
  y `expected_dst_node` opcional para verificar la identidad del destino.
- R4 (NAC-MVP-M03): distinción explícita en políticas `deny` entre bloqueo general por
  filtro (`deny_mode="any_filter"`) y bloqueo exigido mediante una ACL concreta
  (`deny_mode="specific_acl"` con `expected_acl={node, interface, filter_name, direction}`).
  Nunca se deducen requisitos técnicos a partir del campo textual `description`.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

VALID_ACTIONS = frozenset({"allow", "deny"})
VALID_FILTER_DIRECTIONS = frozenset({"in", "out"})
VALID_PROTOCOLS = frozenset({"TCP", "ICMP"})
VALID_DENY_MODES = frozenset({"any_filter", "specific_acl"})

DEFAULT_MAX_TRACES = 256
MIN_MAX_TRACES = 1
MAX_MAX_TRACES = 1024

ALLOWED_ROOT_KEYS = frozenset(
    {
        "name",
        "description",
        "max_traces",
        "inventory",
        "completeness_rules",
        "differential_options",
        "policies",
    }
)
ALLOWED_INVENTORY_KEYS = frozenset({"required_nodes", "required_connected_hosts", "required_filters"})
ALLOWED_REQUIRED_FILTER_KEYS = frozenset({"interface", "filter_name", "direction"})
ALLOWED_COMPLETENESS_KEYS = frozenset(
    {
        "fail_on_parse_errors",
        "fail_on_parse_warnings",
        "fail_on_init_issues",
        "fail_on_undefined_references",
        "ignored_parse_warning_substrings",
    }
)
ALLOWED_DIFFERENTIAL_KEYS = frozenset({"compare_filter_nodes", "compare_filter_names"})
ALLOWED_POLICY_KEYS = frozenset(
    {
        "id",
        "description",
        "category",
        "start_location",
        "src_ip",
        "dst_ip",
        "protocol",
        "dst_port",
        "expected_action",
        "expected_dst_node",
        "deny_mode",
        "expected_acl",
    }
)
ALLOWED_EXPECTED_ACL_KEYS = frozenset({"node", "interface", "filter_name", "direction"})

POLICY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
INTERFACE_SPEC_RE = re.compile(r"^([^\[\]\s]+)\[([^\[\]\s]+)\]$")


@dataclass(frozen=True)
class RequiredFilterSpec:
    interface: str
    filter_name: str
    direction: str = "in"  # "in" | "out"


@dataclass(frozen=True)
class ExpectedAclSpec:
    node: str
    interface: str
    filter_name: str
    direction: str  # "in" | "out"


@dataclass(frozen=True)
class InventorySpec:
    required_nodes: tuple[str, ...]
    required_connected_hosts: tuple[str, ...] = ()
    required_filters: tuple[RequiredFilterSpec, ...] = ()


@dataclass(frozen=True)
class CompletenessRules:
    fail_on_parse_errors: bool = True
    fail_on_parse_warnings: bool = True
    fail_on_init_issues: bool = True
    fail_on_undefined_references: bool = True
    ignored_parse_warning_substrings: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicySpec:
    id: str
    description: str
    start_location: str
    src_ip: str
    dst_ip: str
    protocol: str  # "TCP" | "ICMP" (alcance garantizado del MVP)
    expected_action: str  # "allow" | "deny"
    dst_port: int | None = None
    category: str = "general"  # ej. "connectivity", "security", "diagnostics"
    expected_dst_node: str | None = None
    deny_mode: str | None = None  # "any_filter" | "specific_acl" (solo en expected_action="deny")
    expected_acl: ExpectedAclSpec | None = None

    @property
    def effective_deny_mode(self) -> str | None:
        if self.expected_action != "deny":
            return None
        return self.deny_mode if self.deny_mode is not None else "any_filter"


@dataclass(frozen=True)
class ValidationConfig:
    name: str
    description: str
    inventory: InventorySpec
    completeness_rules: CompletenessRules
    policies: tuple[PolicySpec, ...]
    compare_filter_nodes: tuple[str, ...] = ()
    compare_filter_names: tuple[str, ...] = ()
    max_traces: int = DEFAULT_MAX_TRACES


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Clave JSON duplicada detectada: {key!r}.")
        obj[key] = val
    return obj


def _reject_unknown_keys(obj: dict[str, Any], allowed: frozenset[str], context: str) -> None:
    unknown = sorted(set(obj.keys()) - allowed)
    if unknown:
        raise ValueError(
            f"Clave(s) desconocida(s) en {context}: {unknown}. "
            f"Claves permitidas: {sorted(allowed)}."
        )


def _require_dict(val: Any, path: str) -> dict[str, Any]:
    if not isinstance(val, dict):
        raise ValueError(f"'{path}' debe ser un objeto JSON (dict), recibido {type(val).__name__}.")
    return val


def _require_str(val: Any, path: str, *, allow_empty: bool = False, disallow_outer_ws: bool = True) -> str:
    if not isinstance(val, str):
        raise ValueError(f"'{path}' debe ser una cadena (str), recibido {type(val).__name__}.")
    if not allow_empty and not val.strip():
        raise ValueError(f"'{path}' no puede estar vacío ni contener solo espacios.")
    if disallow_outer_ws and val != val.strip():
        raise ValueError(f"'{path}' no puede tener espacios al inicio o al final: {val!r}.")
    return val


def _require_real_bool(val: Any, path: str) -> bool:
    if type(val) is not bool:
        raise ValueError(
            f"'{path}' debe ser un booleano real (true/false), recibido {val!r} ({type(val).__name__})."
        )
    return val


def _require_real_int(val: Any, path: str) -> int:
    if type(val) is not int:
        raise ValueError(
            f"'{path}' debe ser un entero real (int, no bool ni cadena), recibido {val!r} ({type(val).__name__})."
        )
    return val


def validate_max_traces(val: Any, path: str = "max_traces") -> int:
    n = _require_real_int(val, path)
    if not (MIN_MAX_TRACES <= n <= MAX_MAX_TRACES):
        raise ValueError(
            f"'{path}' fuera del rango permitido ({MIN_MAX_TRACES}..{MAX_MAX_TRACES}): {n}."
        )
    return n


def _require_str_list(
    val: Any,
    path: str,
    *,
    allow_empty: bool = True,
    unique: bool = True,
    disallow_outer_ws: bool = True,
) -> tuple[str, ...]:
    if not isinstance(val, list):
        raise ValueError(
            f"'{path}' debe ser una lista JSON de cadenas, recibido {type(val).__name__}."
        )
    if not allow_empty and len(val) == 0:
        raise ValueError(f"'{path}' debe contener al menos un elemento.")

    result: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(val):
        s = _require_str(item, f"{path}[{idx}]", allow_empty=False, disallow_outer_ws=disallow_outer_ws)
        if unique and s in seen:
            raise ValueError(f"Elemento duplicado en '{path}': {s!r}.")
        seen.add(s)
        result.append(s)
    return tuple(result)


def _require_ipv4(val: Any, path: str) -> str:
    s = _require_str(val, path, allow_empty=False, disallow_outer_ws=True)
    try:
        ipaddress.IPv4Address(s)
    except ValueError as exc:
        raise ValueError(f"'{path}' debe ser una dirección IPv4 válida: {s!r}.") from exc
    return s


def _require_policy_id(val: Any, path: str) -> str:
    pid = _require_str(val, path, allow_empty=False, disallow_outer_ws=True)
    if not POLICY_ID_RE.match(pid):
        raise ValueError(
            f"'{path}' contiene un identificador de política inválido: {pid!r} "
            f"(permitido: letras, dígitos, '_', '-' y '.', comenzando por alfanumérico)."
        )
    return pid


def _validate_expected_acl_spec(acl: ExpectedAclSpec, context: str) -> None:
    if not isinstance(acl, ExpectedAclSpec):
        raise ValueError(f"'{context}' debe ser una instancia de ExpectedAclSpec.")
    _require_str(acl.node, f"{context}.node")
    iface = _require_str(acl.interface, f"{context}.interface")
    if "[" in iface or "]" in iface or any(ch.isspace() for ch in iface):
        raise ValueError(
            f"'{context}.interface' debe ser el nombre de la interfaz sin prefijo de nodo ni espacios: {iface!r}."
        )
    _require_str(acl.filter_name, f"{context}.filter_name")
    if not isinstance(acl.direction, str) or acl.direction not in VALID_FILTER_DIRECTIONS:
        raise ValueError(
            f"'{context}.direction' inválido: {acl.direction!r} "
            f"(permitidos: {sorted(VALID_FILTER_DIRECTIONS)})."
        )


def _validate_policy_spec(pol: PolicySpec, context: str) -> None:
    if not isinstance(pol, PolicySpec):
        raise ValueError(f"'{context}' debe ser una instancia de PolicySpec.")
    _require_policy_id(pol.id, f"{context}.id")
    _require_str(pol.description, f"{context}.description", allow_empty=True, disallow_outer_ws=False)
    _require_str(pol.start_location, f"{context}.start_location", allow_empty=False, disallow_outer_ws=True)
    _require_ipv4(pol.src_ip, f"{context}.src_ip")
    _require_ipv4(pol.dst_ip, f"{context}.dst_ip")
    _require_str(pol.category, f"{context}.category", allow_empty=False, disallow_outer_ws=True)

    if pol.expected_dst_node is not None:
        _require_str(pol.expected_dst_node, f"{context}.expected_dst_node", allow_empty=False, disallow_outer_ws=True)

    if not isinstance(pol.protocol, str) or pol.protocol not in VALID_PROTOCOLS:
        raise ValueError(
            f"'{context}.protocol' inválido o fuera del alcance garantizado del MVP: {pol.protocol!r} "
            f"(permitidos: {sorted(VALID_PROTOCOLS)})."
        )
    if not isinstance(pol.expected_action, str) or pol.expected_action not in VALID_ACTIONS:
        raise ValueError(
            f"'{context}.expected_action' inválido: {pol.expected_action!r} "
            f"(permitidos: {sorted(VALID_ACTIONS)})."
        )

    if pol.protocol == "TCP":
        if pol.dst_port is None:
            raise ValueError(f"'{context}.dst_port' es obligatorio para protocolo TCP.")
        port = _require_real_int(pol.dst_port, f"{context}.dst_port")
        if not (1 <= port <= 65535):
            raise ValueError(f"'{context}.dst_port' fuera de rango TCP (1..65535): {port}.")
    elif pol.protocol == "ICMP":
        if pol.dst_port is not None:
            raise ValueError(
                f"'{context}.dst_port' no aplica para protocolo ICMP (debe omitirse o ser null), "
                f"recibido {pol.dst_port!r}."
            )

    if pol.expected_action == "allow":
        if pol.deny_mode is not None:
            raise ValueError(f"'{context}.deny_mode' solo aplica a políticas con expected_action='deny'.")
        if pol.expected_acl is not None:
            raise ValueError(f"'{context}.expected_acl' solo aplica a políticas con expected_action='deny'.")
    else:  # deny
        eff_mode = pol.effective_deny_mode
        if not isinstance(eff_mode, str) or eff_mode not in VALID_DENY_MODES:
            raise ValueError(
                f"'{context}.deny_mode' inválido: {pol.deny_mode!r} "
                f"(permitidos: {sorted(VALID_DENY_MODES)})."
            )
        if eff_mode == "any_filter":
            if pol.expected_acl is not None:
                raise ValueError(
                    f"'{context}.expected_acl' no debe especificarse cuando deny_mode='any_filter'."
                )
        else:  # specific_acl
            if pol.expected_acl is None:
                raise ValueError(
                    f"'{context}.expected_acl' es obligatorio cuando deny_mode='specific_acl'."
                )
            _validate_expected_acl_spec(pol.expected_acl, f"{context}.expected_acl")


def validate_validation_config(config: ValidationConfig) -> ValidationConfig:
    """Valida en memoria una instancia de ValidationConfig antes de consultar Batfish."""
    if not isinstance(config, ValidationConfig):
        raise ValueError(f"Se esperaba ValidationConfig, recibido {type(config).__name__}.")
    _require_str(config.name, "name", allow_empty=False, disallow_outer_ws=True)
    _require_str(config.description, "description", allow_empty=True, disallow_outer_ws=False)
    validate_max_traces(config.max_traces, "max_traces")

    if not isinstance(config.inventory, InventorySpec):
        raise ValueError("inventory debe ser una instancia de InventorySpec.")
    req_nodes = _require_str_list(list(config.inventory.required_nodes), "inventory.required_nodes", allow_empty=False)
    req_nodes_set = set(req_nodes)
    req_hosts = _require_str_list(
        list(config.inventory.required_connected_hosts), "inventory.required_connected_hosts", allow_empty=True
    )
    for host in req_hosts:
        if host not in req_nodes_set:
            raise ValueError(
                f"Host en 'inventory.required_connected_hosts' ({host!r}) no está declarado en 'inventory.required_nodes'."
            )

    seen_filters: set[tuple[str, str]] = set()
    for idx, rf in enumerate(config.inventory.required_filters):
        if not isinstance(rf, RequiredFilterSpec):
            raise ValueError(f"inventory.required_filters[{idx}] debe ser RequiredFilterSpec.")
        iface = _require_str(rf.interface, f"inventory.required_filters[{idx}].interface")
        m = INTERFACE_SPEC_RE.match(iface)
        if not m:
            raise ValueError(
                f"'inventory.required_filters[{idx}].interface' debe tener formato 'nodo[interfaz]', recibido {iface!r}."
            )
        _require_str(rf.filter_name, f"inventory.required_filters[{idx}].filter_name")
        if not isinstance(rf.direction, str) or rf.direction not in VALID_FILTER_DIRECTIONS:
            raise ValueError(
                f"'inventory.required_filters[{idx}].direction' inválido: {rf.direction!r} "
                f"(permitidos: {sorted(VALID_FILTER_DIRECTIONS)})."
            )
        fkey = (iface, rf.direction)
        if fkey in seen_filters:
            raise ValueError(f"Filtro requerido duplicado en 'inventory.required_filters': {fkey!r}.")
        seen_filters.add(fkey)

    cr = config.completeness_rules
    if not isinstance(cr, CompletenessRules):
        raise ValueError("completeness_rules debe ser una instancia de CompletenessRules.")
    _require_real_bool(cr.fail_on_parse_errors, "completeness_rules.fail_on_parse_errors")
    _require_real_bool(cr.fail_on_parse_warnings, "completeness_rules.fail_on_parse_warnings")
    _require_real_bool(cr.fail_on_init_issues, "completeness_rules.fail_on_init_issues")
    _require_real_bool(cr.fail_on_undefined_references, "completeness_rules.fail_on_undefined_references")
    _require_str_list(
        list(cr.ignored_parse_warning_substrings),
        "completeness_rules.ignored_parse_warning_substrings",
        allow_empty=True,
        disallow_outer_ws=False,
    )

    _require_str_list(list(config.compare_filter_nodes), "differential_options.compare_filter_nodes", allow_empty=True)
    _require_str_list(list(config.compare_filter_names), "differential_options.compare_filter_names", allow_empty=True)

    if not config.policies:
        raise ValueError("Debe definirse al menos una política en 'policies'.")
    seen_ids: set[str] = set()
    for idx, pol in enumerate(config.policies):
        _validate_policy_spec(pol, f"policies[{idx}]")
        if pol.id in seen_ids:
            raise ValueError(f"ID de política duplicado: {pol.id!r}.")
        seen_ids.add(pol.id)

    return config


def load_validation_config(path: str | Path) -> ValidationConfig:
    """Carga y valida estrictamente un archivo JSON de inventario y políticas."""
    cfg_path = Path(path)
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Archivo de políticas no encontrado: {cfg_path}")

    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"El archivo de políticas no es UTF-8 válido: {cfg_path}") from exc

    try:
        raw = json.loads(raw_text, object_pairs_hook=_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON sintácticamente inválido en {cfg_path}: {exc}") from exc

    root = _require_dict(raw, "root")
    _reject_unknown_keys(root, ALLOWED_ROOT_KEYS, "raíz del JSON")

    if "name" in root:
        cfg_name = _require_str(root["name"], "name", allow_empty=False, disallow_outer_ws=True)
    else:
        cfg_name = _require_str(cfg_path.stem, "name", allow_empty=False, disallow_outer_ws=True)

    if "description" in root:
        cfg_desc = _require_str(root["description"], "description", allow_empty=True, disallow_outer_ws=False)
    else:
        cfg_desc = ""

    max_traces = (
        validate_max_traces(root["max_traces"], "max_traces")
        if "max_traces" in root
        else DEFAULT_MAX_TRACES
    )

    # --- inventory (obligatorio) ---
    if "inventory" not in root:
        raise ValueError("Falta la sección obligatoria 'inventory'.")
    inv_raw = _require_dict(root["inventory"], "inventory")
    _reject_unknown_keys(inv_raw, ALLOWED_INVENTORY_KEYS, "inventory")

    if "required_nodes" not in inv_raw:
        raise ValueError("Falta el campo obligatorio 'inventory.required_nodes'.")
    req_nodes = _require_str_list(inv_raw["required_nodes"], "inventory.required_nodes", allow_empty=False)

    req_hosts: tuple[str, ...] = ()
    if "required_connected_hosts" in inv_raw:
        req_hosts = _require_str_list(
            inv_raw["required_connected_hosts"], "inventory.required_connected_hosts", allow_empty=True
        )

    req_filters_list: list[RequiredFilterSpec] = []
    if "required_filters" in inv_raw:
        rf_raw = inv_raw["required_filters"]
        if not isinstance(rf_raw, list):
            raise ValueError(
                f"'inventory.required_filters' debe ser una lista JSON, recibido {type(rf_raw).__name__}."
            )
        for idx, item in enumerate(rf_raw):
            fdict = _require_dict(item, f"inventory.required_filters[{idx}]")
            _reject_unknown_keys(fdict, ALLOWED_REQUIRED_FILTER_KEYS, f"inventory.required_filters[{idx}]")
            for req_key in ("interface", "filter_name"):
                if req_key not in fdict:
                    raise ValueError(f"Falta el campo obligatorio 'inventory.required_filters[{idx}].{req_key}'.")
            iface = _require_str(fdict["interface"], f"inventory.required_filters[{idx}].interface")
            fname = _require_str(fdict["filter_name"], f"inventory.required_filters[{idx}].filter_name")
            if "direction" in fdict:
                direction = _require_str(fdict["direction"], f"inventory.required_filters[{idx}].direction")
            else:
                direction = "in"
            if direction not in VALID_FILTER_DIRECTIONS:
                raise ValueError(
                    f"'inventory.required_filters[{idx}].direction' inválido: {direction!r} "
                    f"(permitidos: {sorted(VALID_FILTER_DIRECTIONS)})."
                )
            req_filters_list.append(
                RequiredFilterSpec(interface=iface, filter_name=fname, direction=direction)
            )

    # --- completeness_rules (opcional) ---
    if "completeness_rules" in root:
        comp_raw = _require_dict(root["completeness_rules"], "completeness_rules")
        _reject_unknown_keys(comp_raw, ALLOWED_COMPLETENESS_KEYS, "completeness_rules")
    else:
        comp_raw = {}

    comp_rules = CompletenessRules(
        fail_on_parse_errors=(
            _require_real_bool(comp_raw["fail_on_parse_errors"], "completeness_rules.fail_on_parse_errors")
            if "fail_on_parse_errors" in comp_raw
            else True
        ),
        fail_on_parse_warnings=(
            _require_real_bool(comp_raw["fail_on_parse_warnings"], "completeness_rules.fail_on_parse_warnings")
            if "fail_on_parse_warnings" in comp_raw
            else True
        ),
        fail_on_init_issues=(
            _require_real_bool(comp_raw["fail_on_init_issues"], "completeness_rules.fail_on_init_issues")
            if "fail_on_init_issues" in comp_raw
            else True
        ),
        fail_on_undefined_references=(
            _require_real_bool(
                comp_raw["fail_on_undefined_references"], "completeness_rules.fail_on_undefined_references"
            )
            if "fail_on_undefined_references" in comp_raw
            else True
        ),
        ignored_parse_warning_substrings=(
            _require_str_list(
                comp_raw["ignored_parse_warning_substrings"],
                "completeness_rules.ignored_parse_warning_substrings",
                allow_empty=True,
                disallow_outer_ws=False,
            )
            if "ignored_parse_warning_substrings" in comp_raw
            else ()
        ),
    )

    # --- differential_options (opcional) ---
    if "differential_options" in root:
        diff_raw = _require_dict(root["differential_options"], "differential_options")
        _reject_unknown_keys(diff_raw, ALLOWED_DIFFERENTIAL_KEYS, "differential_options")
    else:
        diff_raw = {}

    compare_nodes = (
        _require_str_list(diff_raw["compare_filter_nodes"], "differential_options.compare_filter_nodes")
        if "compare_filter_nodes" in diff_raw
        else ()
    )
    compare_names = (
        _require_str_list(diff_raw["compare_filter_names"], "differential_options.compare_filter_names")
        if "compare_filter_names" in diff_raw
        else ()
    )

    # --- policies (obligatorio, no vacío) ---
    if "policies" not in root:
        raise ValueError("Falta la sección obligatoria 'policies'.")
    pols_raw = root["policies"]
    if not isinstance(pols_raw, list) or len(pols_raw) == 0:
        raise ValueError("'policies' debe ser una lista JSON no vacía.")

    pol_list: list[PolicySpec] = []
    for idx, item in enumerate(pols_raw):
        pdict = _require_dict(item, f"policies[{idx}]")
        _reject_unknown_keys(pdict, ALLOWED_POLICY_KEYS, f"policies[{idx}]")
        for req_key in ("id", "start_location", "src_ip", "dst_ip", "protocol", "expected_action"):
            if req_key not in pdict:
                raise ValueError(f"Falta el campo obligatorio 'policies[{idx}].{req_key}'.")

        pid = _require_policy_id(pdict["id"], f"policies[{idx}].id")
        desc = (
            _require_str(pdict["description"], f"policies[{idx}].description", allow_empty=True, disallow_outer_ws=False)
            if "description" in pdict
            else pid
        )
        cat = (
            _require_str(pdict["category"], f"policies[{idx}].category", allow_empty=False, disallow_outer_ws=True)
            if "category" in pdict
            else "general"
        )
        start_loc = _require_str(pdict["start_location"], f"policies[{idx}].start_location")
        src_ip = _require_ipv4(pdict["src_ip"], f"policies[{idx}].src_ip")
        dst_ip = _require_ipv4(pdict["dst_ip"], f"policies[{idx}].dst_ip")
        proto = _require_str(pdict["protocol"], f"policies[{idx}].protocol")
        action = _require_str(pdict["expected_action"], f"policies[{idx}].expected_action")

        expected_dst_node: str | None = None
        if "expected_dst_node" in pdict and pdict["expected_dst_node"] is not None:
            expected_dst_node = _require_str(pdict["expected_dst_node"], f"policies[{idx}].expected_dst_node")

        raw_port = pdict.get("dst_port", None)
        if proto not in VALID_PROTOCOLS:
            raise ValueError(
                f"'policies[{idx}].protocol' inválido o fuera del alcance garantizado del MVP: {proto!r} "
                f"(permitidos: {sorted(VALID_PROTOCOLS)})."
            )
        if proto == "TCP":
            if raw_port is None:
                raise ValueError(f"'policies[{idx}].dst_port' es obligatorio para protocolo TCP.")
            dst_port: int | None = _require_real_int(raw_port, f"policies[{idx}].dst_port")
            if not (1 <= dst_port <= 65535):
                raise ValueError(f"'policies[{idx}].dst_port' fuera de rango TCP (1..65535): {dst_port}.")
        else:  # ICMP
            if raw_port is not None:
                raise ValueError(
                    f"'policies[{idx}].dst_port' no aplica para protocolo ICMP (debe omitirse o ser null), "
                    f"recibido {raw_port!r}."
                )
            dst_port = None

        deny_mode: str | None = None
        if "deny_mode" in pdict and pdict["deny_mode"] is not None:
            deny_mode = _require_str(pdict["deny_mode"], f"policies[{idx}].deny_mode")

        expected_acl: ExpectedAclSpec | None = None
        if "expected_acl" in pdict and pdict["expected_acl"] is not None:
            acl_dict = _require_dict(pdict["expected_acl"], f"policies[{idx}].expected_acl")
            _reject_unknown_keys(acl_dict, ALLOWED_EXPECTED_ACL_KEYS, f"policies[{idx}].expected_acl")
            for req_acl_key in ("node", "interface", "filter_name", "direction"):
                if req_acl_key not in acl_dict:
                    raise ValueError(
                        f"Falta el campo obligatorio 'policies[{idx}].expected_acl.{req_acl_key}'."
                    )
            expected_acl = ExpectedAclSpec(
                node=_require_str(acl_dict["node"], f"policies[{idx}].expected_acl.node"),
                interface=_require_str(acl_dict["interface"], f"policies[{idx}].expected_acl.interface"),
                filter_name=_require_str(acl_dict["filter_name"], f"policies[{idx}].expected_acl.filter_name"),
                direction=_require_str(acl_dict["direction"], f"policies[{idx}].expected_acl.direction"),
            )

        pol_list.append(
            PolicySpec(
                id=pid,
                description=desc,
                start_location=start_loc,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=proto,
                expected_action=action,
                dst_port=dst_port,
                category=cat,
                expected_dst_node=expected_dst_node,
                deny_mode=deny_mode,
                expected_acl=expected_acl,
            )
        )

    config = ValidationConfig(
        name=cfg_name,
        description=cfg_desc,
        inventory=InventorySpec(
            required_nodes=req_nodes,
            required_connected_hosts=req_hosts,
            required_filters=tuple(req_filters_list),
        ),
        completeness_rules=comp_rules,
        policies=tuple(pol_list),
        compare_filter_nodes=compare_nodes,
        compare_filter_names=compare_names,
        max_traces=max_traces,
    )
    return validate_validation_config(config)
