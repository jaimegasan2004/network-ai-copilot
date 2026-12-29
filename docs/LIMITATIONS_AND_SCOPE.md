# Limitations & Engineering Scope (`v0.2.0`)

This document transparently states the engineering boundaries and known limitations of `v0.2.0` so users never mistake offline static verification or deterministic report explanation for live production certification or general-purpose generative AI.

---

## 1. Methodological Boundaries (Offline Static Modeling)

1. **Offline model ≠ live production network:** Batfish models static device configuration files. It does **not** observe:
   - Physical layer status (optics, cabling, interface errors, transceiver mismatches).
   - Dynamic runtime state (live ARP/MAC tables, flapping BGP/OSPF adjacencies, hardware TCAM/FIB exhaustion, CPU load, latency/RTT).
   - Host-based firewalls (`iptables`/`nftables`/Windows Firewall), load balancers, or application-layer health unless explicitly modeled.
   - Drift between running configuration and saved/exported configuration snapshots.
2. **Scoped conclusions:** `PASS_NO_OBSERVED_DIFF_IN_SCOPE` means *all configured policies pass and no functional differences were observed within the queried snapshots and differential scope*. It is **not** a universal proof of zero impact outside configured policies and topologies.
3. **SHA-256 verifies integrity and consistency, NOT cryptographic authenticity:** Report hashes (`metadata.deterministic_sha256`), input fingerprints, and release manifests detect accidental corruption or unsynchronized edits. They do **not** provide cryptographic authenticity against an actor with local write privileges who consistently rewrites an entire report and recomputes its SHA-256 hash. Authenticity would require external digital signatures or keyed MACs (HMAC), which are out of scope in `v0.2.0`.

---

## 2. Functional Scope of `v0.2.0`

- **Device format validated:** Synthetic **Cisco IOS (`version 15.2`)** configurations plus Batfish host JSON descriptors.
- **Routing & filtering validated:** Single-area **OSPF (verified on Area 0 and Area 10)**, static host default routes, ECMP (tested at 2-way, 3-way, and 64-path scales), and extended IPv4 ACLs applied `in` or `out`.
- **Protocols guaranteed:** **`TCP`** (ports `1..65535`) and **`ICMP`** (no port). Other protocols (`UDP`, `GRE`, `IPsec`, `IPv6`) are intentionally rejected by strict schema validation.
- **Exclusively deterministic `explain` subcommand (zero generative backends):** `v0.2.0` contains **zero LLMs, zero SLMs, zero generative backends, zero GPU inference, and zero external API calls**. All explanations are produced deterministically from `EvidenceStore` + audited bilingual templates (`EN`/`ES`) + `AntiHallucinationGuardrail`.
- **Out of scope in `v0.2.0`:** Multi-vendor configs (Juniper, Arista, Palo Alto, Fortinet), BGP, NAT, multi-VRF leaking, stateful firewalls, L2 switching/STP/VLAN trunks, QoS/DSCP, DNS/DHCP, live packet capture, live device collection/push (SSH/Ansible), web server/API, and generative AI backends.

---

## 3. Known Limitations of the Deterministic `explain` Subcommand (Updated in `NAC-RD-003-P1`)

Following `NAC-RD-003-P1`, `explain` passed **78 / 78** bilingual evaluation cases (**30/30** `RD-002`, **24/24** `RD-003` frozen unseen, and **24/24** `RD-003-P1` frozen unseen) with **100 % verdict preservation**, **100 % guardrail compliance**, and **0 fabricated entities**. The inherent boundaries of a deterministic rule-based explainer remain transparently documented:

| ID | Limitation | Observed Behavior & Safety Impact |
|---|---|---|
| **LE-1** | **Deterministic rule-based natural-language coverage** | Unrecognized or open-domain questions abstain safely (`OUT_OF_SCOPE` with `UNRECOGNIZED_OR_OUT_OF_SCOPE`) instead of forcing an irrelevant summary; mixed questions split into verifiable offline evidence plus explicit partial abstention (`PARTIAL_OUT_OF_SCOPE`). Very colloquial phrasing or synonyms outside the EN/ES rule vocabulary may still trigger safe abstention rather than answering a valid intent (fail-safe: never hallucinates or flips verdicts). |
| **LE-2** | **Nonexistent requested entities are never placed inside grounded prose** | When a question references nodes, policies, filters, or IPs absent from the report, `explain` emits an explicit unmatched-entity notice (listing absent categories/counts plus actual grounded nodes and policies) and populates `unmatched_requested_entities` (and a clearly marked header line in Markdown). Nonexistent tokens are intentionally excluded from `verified_facts` and `interpretation` so `AntiHallucinationGuardrail` entity-whitelist enforcement stays 100 % strict. |
| **LE-3** | **Language detection heuristic** | Automatic ES/EN detection (`--lang auto`) uses bilingual lexical hints; very short or highly mixed-language inputs can be disambiguated explicitly with `--lang en` or `--lang es`. |
| **LE-4** | **Report schema & integrity gate** | `explain` was verified on **35/35** existing project JSON reports (**22/22** `v0.1.0` reports in EN+ES plus **13/13** historical `NAC-0003` reports). Any JSON file lacking `metadata.deterministic_sha256`, failing schema validation, containing duplicate JSON keys/policy IDs, or failing cross-field consistency is rejected fail-closed (`exit code 1`). |

---

## 4. Residual Operational & Audit Limitations (Carried from `v0.1.0`)

| ID | Limitation | Severity | Explanation & Operational Mitigation |
|---|---|---|---|
| **LR-1** | **Pre-existing file symlink inside `--out-dir` not empirically tested on Windows** | Non-blocking (Pending on Linux/WSL) | `resolve_report_paths()` enforces confinement, but creating regular-file symlinks on Windows requires elevated privileges intentionally not used during auditing. |
| **LR-2** | **Manual lockfile cleanup after abrupt process termination (`SIGKILL` / `TerminateProcess` / power loss)** | Non-blocking (Fail-closed) | An abruptly killed writer leaves `.<stem>.nac.lock` without corrupting existing reports. Subsequent runs fail closed naming the lockfile; operator deletes the stale lock once the PID is confirmed dead. |
| **LR-3** | **External concurrent mutation during `shutil.copytree` staging** | Non-blocking | Private staging eliminates the TOCTOU window between hashing and `bf.init_snapshot()`. Operating on immutable/version-controlled snapshot directories prevents mid-copy changes. |
| **LR-4** | **Batfish JVM memory footprint** | Operational | Batfish requires ~0.9–1.7 GiB RAM inside Docker/WSL 2 even for small synthetic topologies. |
| **LR-5** | **Batfish parser feature coverage** | Upstream tool behavior | Certain IOS commands generate Batfish parse warnings, which `completeness.py` intentionally flags as `UNKNOWN` unless explicitly ignored in `completeness_rules.ignored_parse_warning_substrings`. |
