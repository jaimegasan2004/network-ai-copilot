# Limitations & Engineering Scope (`v0.1.0`)

`v0.1.0` was independently audited and approved as **`APTO CON LIMITACIONES`** (*fit for MVP v0.1.0 with documented limitations*). This document states those boundaries transparently so users never mistake offline static verification for live production certification.

---

## 1. Methodological Boundaries (Offline Static Modeling)

1. **Offline model ≠ live production network:** Batfish models static device configuration files. It does **not** observe:
   - Physical layer status (optics, cabling, interface errors, transceiver mismatches).
   - Dynamic runtime state (live ARP/MAC tables, flapping BGP/OSPF adjacencies, hardware TCAM/FIB exhaustion, CPU load).
   - Host-based firewalls (`iptables`/`nftables`/Windows Firewall), load balancers, or application-layer health unless explicitly modeled.
   - Drift between running configuration and saved/exported configuration snapshots.
2. **Scoped conclusions:** `PASS_NO_OBSERVED_DIFF_IN_SCOPE` means *all configured policies pass and no functional differences were observed within the queried snapshots and differential scope*. It is **not** a universal proof of zero impact outside configured policies and topologies.

---

## 2. Functional Scope of `v0.1.0`

- **Device format validated:** Synthetic **Cisco IOS (`version 15.2`)** configurations plus Batfish host JSON descriptors.
- **Routing & filtering validated:** Single-area **OSPF (verified on Area 0 and Area 10)**, static host default routes, ECMP (tested at 2-way, 3-way, and 64-path scales), and extended IPv4 ACLs applied `in` or `out`.
- **Protocols guaranteed:** **`TCP`** (ports `1..65535`) and **`ICMP`** (no port). Other protocols (`UDP`, `GRE`, `IPsec`, `IPv6`) are intentionally rejected by strict schema validation in `v0.1.0`.
- **Deterministic core (no LLM integration yet):** `v0.1.0` executes purely deterministic static verification with zero LLM or generative AI runtime calls.
- **Release vs. internal package version:** Public release `v0.1.0` preserves the frozen audited `nac_validator` package whose internal `__version__` string is `"0.2.0"` (unchanged so the audited core remains byte-for-byte identical).
- **Out of scope in `v0.1.0`:** Multi-vendor configs (Juniper, Arista, Palo Alto, Fortinet), BGP, NAT, multi-VRF leaking, stateful firewalls, L2 switching/STP/VLAN trunks, live device collection, web server/API, and generative AI integration.

---

## 3. Residual Operational & Audit Limitations (Carried from Independent Re-Audit)

| ID | Limitation | Severity | Explanation & Operational Mitigation |
|---|---|---|---|
| **LR-1** | **Pre-existing file symlink inside `--out-dir` not empirically tested on Windows** | Non-blocking (Pending on Linux/WSL) | `resolve_report_paths()` enforces confinement (`p.resolve(strict=False).parent != resolved_dir`), but creating regular-file symlinks on Windows requires Administrator/Developer Mode privileges that were intentionally not elevated during auditing. |
| **LR-2** | **Manual lockfile cleanup after abrupt process termination (`SIGKILL` / `TerminateProcess` / power loss)** | Non-blocking (Fail-closed) | Verified experimentally: an abruptly killed writer leaves `.<stem>.nac.lock` (containing PID + timestamp) without corrupting existing reports. Subsequent runs fail closed naming the lockfile; operator deletes the stale lock once the PID is confirmed dead. |
| **LR-3** | **External concurrent mutation during `shutil.copytree` staging** | Non-blocking | Private staging eliminates the TOCTOU window between hashing and `bf.init_snapshot()` (hashes and analyzed material always match 100 % once staged). Operating on immutable/version-controlled snapshot directories prevents mid-copy changes. |
| **LR-4** | **Batfish JVM memory footprint** | Operational | Batfish requires ~0.9–1.7 GiB RAM inside Docker/WSL 2 even for small synthetic topologies. |
| **LR-5** | **Batfish parser feature coverage** | Upstream tool behavior | Certain IOS commands (e.g., `maximum-paths` under `router ospf`) generate Batfish parse warnings, which `completeness.py` intentionally flags as `UNKNOWN` unless explicitly ignored in `completeness_rules.ignored_parse_warning_substrings`. |
