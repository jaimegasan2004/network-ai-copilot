# Network AI Copilot — Offline Differential Network Change Validator (`v0.1.0`)

**Offline network change validation and security policy verification using Batfish and Python.**  
Evaluates network configuration snapshots before deployment with **three-state verdicts (`PASS` / `FAIL` / `UNKNOWN`)**, **full ECMP multipath coverage**, **explicit ACL block attribution**, **atomic JSON/Markdown/HTML reporting**, and **cryptographic input/output traceability**.

> **Project status (`v0.1.0` — Audited MVP):** Independently verified against synthetic Cisco IOS topologies (**OSPF Area 0 and Area 10**: linear 3-router, 2-way ECMP diamond, 3-way ECMP fabric, and 64-path ECMP stress tests) with **87/87 unit tests**, **12/12 historical integration scenarios**, **6/6 novel topology scenarios**, and **zero false `PASS`**.  
> **Deterministic engine (no LLM yet):** The `v0.1.0` engine is **100 % deterministic** and does **not** integrate an LLM or generative AI at runtime; it establishes a verifiable, audit-grade baseline first. This release is an **offline static-analysis MVP**, **not** a production-certified or multi-vendor tool — see [Limitations & Scope](docs/LIMITATIONS_AND_SCOPE.md).  
> **Versioning note:** Public release tag **`v0.1.0`** packages the exact independently audited `nac_validator` module carrying internal Python `__version__ = "0.2.0"`, preserved untouched to maintain byte-for-byte fidelity with the audited core.

---

## Why This Project Exists

Standard diff checks and single-path reachability tests routinely miss subtle network regressions:

1. **`diff == 0` does not mean compliant:** an unchanged misconfiguration can silently violate security policy.
2. **Single-path checks hide partial ECMP failures:** if 1 of 3 equal-cost OSPF paths drops HTTP traffic due to a rogue ingress ACL, naive reachability checks can still report the destination as reachable.
3. **`NO_ROUTE` is not proof of ACL enforcement:** traffic dying due to a broken OSPF route does not prove that a security ACL actually blocks it.
4. **Incomplete snapshots cause false confidence:** missing router configs or syntax parse warnings can silently mask broken paths unless gated on *both* reference and candidate snapshots.
5. **Attribution matters:** a packet dropped by an upstream transit ACL before reaching the required perimeter firewall/router ACL does not prove the perimeter ACL is correctly configured.

`nac_validator` enforces strict engineering invariants so uncertainty **never** silently turns into `PASS`.

---

## Key Capabilities (`v0.1.0`)

- **Engine/Data Separation:** Zero hardcoded hostnames, interfaces, IP addresses, or ACL names; all inventory, completeness rules, and policies live in external, strictly validated JSON files (`TCP` and `ICMP`).
- **Three-State Verdict Model (`PASS` / `FAIL` / `UNKNOWN`):** Implements all 9 `(PASS / FAIL / UNKNOWN)²` reference-to-candidate transitions, explicitly separating **absolute candidate compliance** from **change impact** (`NEW_REGRESSION`, `REMEDIATED`, `PREEXISTING_VIOLATION`, `UNCHANGED_COMPLIANT`, and `INDETERMINATE_*`).
- **Full ECMP Coverage Verification:** Tracks retrieved vs. available traces (`TraceCount`) up to a bounded configurable `max_traces` (`1..1024`), prevents `PASS` on truncated or inconsistent trace sets, and still flags conclusive counterexamples as `FAIL`.
- **Structured ACL Block Attribution:** Distinguishes general filter blocking (`deny_mode: "any_filter"`) from specific point enforcement (`deny_mode: "specific_acl"` specifying `node`, `interface`, `filter_name`, and `direction`).
- **Completeness & Parse Quality Gate (Both Snapshots):** Checks required nodes, connected L3 hosts, required `in`/`out` filters, `fileParseStatus`, `parseWarning`, `initIssues`, and `undefinedReferences` on both reference and candidate snapshots.
- **Self-Contained Local HTML Reports:** Read-only HTML5 dashboards generated directly from the engine's JSON output — zero external CDNs, strict Content-Security-Policy (`default-src 'none'`), verified XSS resistance in Chromium, interactive policy filtering, hop-by-hop ECMP path views, ACL block indicators, and deterministic SHA-256 fingerprints.
- **Hardened Local CLI & Transactional Output:** Restricts Batfish connections strictly to loopback (`127.0.0.1`, `localhost`, `::1`), blocks path traversal and reserved Windows filenames, enforces per-stem exclusive locking (`O_CREAT|O_EXCL`) with rollback on multi-file publication errors, freezes snapshots in private staging before hashing/upload, and differentiates exit codes (`0=PASS`, `1=Input/Safety Error`, `2=FAIL`, `3=UNKNOWN`, `4=Operational Error`).

---

## Visual Preview (Self-Contained HTML Reports)

All three pre-generated reports from real local Batfish runs are included in [`demos/`](demos/) and can be opened offline in any browser:

| Scenario | Verdict | CLI Exit | Key Engineering Signal |
|---|---|---|---|
| **Demo 1 — ACL Migration Fix** ([`demo_01_lab01_pass.html`](demos/demo_01_lab01_pass.html)) | **`PASS`** (`PASS_REMEDIATED`) | `0` | HTTP→HTTPS migration verified across 2/2 ECMP paths with explicit `ACL_BRANCH_OUT (out)` attribution. |
| **Demo 2 — Partial ECMP Regression** ([`demo_02_scenario11_ecmp_fail.html`](demos/demo_02_scenario11_ecmp_fail.html)) | **`FAIL`** (`FAIL_NEW_REGRESSION`) | `2` | 1/2 ECMP paths accepted (`core-a`), 1/2 dropped (`core-b[GigabitEthernet0/0] / ACL_CORE_B_BLOCK_HTTP in`) — detected even when `differentialReachability` returns 0 rows. |
| **Demo 3 — Indeterminate Baseline** ([`demo_03_r5_ref_unknown.html`](demos/demo_03_r5_ref_unknown.html)) | **`UNKNOWN`** (`UNKNOWN_REFERENCE_POLICY_INDETERMINATE`) | `3` | Candidate passes all policies (`3/3`), but reference had `NO_ROUTE` on `B3_RDP_DENY` (`UNKNOWN`), blocking a false global `PASS`. |

![Demo 2 — Partial ECMP Failure Overview](docs/screenshots/demo_02_scenario11_ecmp_fail_top.png)

![Demo 2 — Hop-by-Hop ECMP Trace & ACL Attribution Detail](docs/screenshots/demo_02_scenario11_ecmp_fail_detail.png)

---

## Architecture Overview

```text
  reference_snapshot/     candidate_snapshot/       policy.json
          │                       │                      │
          ▼                       ▼                      ▼
   [Frozen Private Staging + SHA-256 Fingerprints]  [Strict JSON Validator]
          │                       │                      │
          └───────────┬───────────┘──────────────────────┘
                      ▼
          [Local Batfish Engine (127.0.0.1:9996-9997)]
          Isolated ephemeral network (<net>__<run_id>)
                      │
        ┌─────────────┼──────────────┐
        ▼             ▼              ▼
  Completeness   All-Traces ECMP  Native Differential
  Gate (Ref+Cand) + ACL Steps     (filters, routes, ifaces)
        └─────────────┼──────────────┘
                      ▼
       [Deterministic 3-State Evaluator (evaluator.py)]
        PASS / FAIL / UNKNOWN · 9 Transitions · SHA-256
                      │
                      ▼
    [Transactional Locked Publisher (reporting.py + html_report.py)]
       ├── <stem>.json   (Structured source of truth)
       ├── <stem>.md     (Human-readable audit summary)
       └── <stem>.html   (Self-contained read-only dashboard)
```

For full module-level design details, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Quickstart (3 Steps, 100 % Local, $0 Cost)

### 1. Start Batfish locally (loopback only)
```bash
docker run -d --name nac-batfish-local \
  -p 127.0.0.1:9996:9996 \
  -p 127.0.0.1:9997:9997 \
  batfish/batfish@sha256:7909378197c5a3974f2e8180af58cef0ca17b74d1cd9ba39f2d1fddb64737e55
```

### 2. Create a Python virtual environment and install pinned dependencies
```bash
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements-lock.txt
```

### 3. Run a validation and open the generated HTML report
```bash
python -m nac_validator \
  --reference topologies/branch_ecmp/ref_ecmp_ok \
  --candidate topologies/branch_ecmp/cand_ecmp_partial_block \
  --policy policies/branch_ecmp_policy.json \
  --out-dir ./out \
  --stem ecmp_partial_check
```
This exits with code **`2` (`FAIL`)** and writes `./out/ecmp_partial_check.{json,md,html}`.

### Run the offline unit test suite (no Docker required)
```bash
python -m unittest discover -s tests -p "test_*.py" -v
```
Expected result: **`87 / 87` tests passing**.

---

## Documentation Index

- **[Architecture](docs/ARCHITECTURE.md):** Package layout, evaluation invariants, transactional publishing, and determinism model.
- **[Installation & Usage](docs/INSTALLATION_AND_USAGE.md):** Full CLI reference, exit codes (`0/1/2/3/4`), PowerShell/Bash examples, and troubleshooting.
- **[Demo Walkthrough](docs/DEMO_WALKTHROUGH.md):** Guided 5-minute demonstration script for technical reviewers and network engineers.
- **[Verified Results](docs/VERIFIED_RESULTS.md):** Summary of all verified unit, integration, novel-topology, concurrency, rollback, and Chromium XSS tests.
- **[Limitations & Scope](docs/LIMITATIONS_AND_SCOPE.md):** Explicit engineering boundaries, offline modeling caveats, and residual operational risks.
- **[AI-Assisted Development Disclosure](docs/AI_ASSISTED_DEVELOPMENT.md):** Transparent documentation of how AI assistance was used alongside human engineering ownership and independent auditing.

---

## Verified Scope & Explicit Limitations

- **Offline static modeling ≠ live production network:** Batfish models configuration files statically; it does not observe physical links, live ARP/MAC tables, hardware TCAM/CPU limits, host firewalls, or application service health.
- **Supported scope (`v0.1.0`):** Synthetic Cisco IOS (`version 15.2`), **OSPF (Area 0 and Area 10)**, extended IPv4 ACLs (`in`/`out`), and `TCP` / `ICMP` policies. Multi-vendor configs, BGP, NAT, stateful firewalls, VRFs, and IPsec are out of scope in `v0.1.0`.
- **Deterministic engine (no LLM integration yet):** Despite the umbrella project name (*Network AI Copilot*), `v0.1.0` intentionally establishes a **100 % deterministic, auditable verification core first** — zero LLM calls, zero hallucinations in verdicts.
- **AI-assisted development transparency:** AI coding assistants were used during development, testing, and auditing under human ownership and empirical verification — see [`docs/AI_ASSISTED_DEVELOPMENT.md`](docs/AI_ASSISTED_DEVELOPMENT.md).
- **Versioning clarity (`v0.1.0` vs. `0.2.0`):** The public GitHub release is **`v0.1.0`**, while the internal module attribute `nac_validator.__version__` remains `"0.2.0"` because the audited functional core was frozen byte-for-byte without modification.
- **Residual operational notes from independent audit:** File-level `os.symlink` pre-existing target test inside `--out-dir` was not executed on Windows without elevated privileges (code guard is implemented and pending verification on Linux/WSL); abrupt `SIGKILL` / `TerminateProcess` during file commit fails closed leaving a named `.<stem>.nac.lock` file requiring manual cleanup.

---

## License & Attribution

Copyright © 2026 **Jaime García Sánchez**.  
Licensed under the **[Apache License, Version 2.0](LICENSE)** (see also [`NOTICE`](NOTICE) for third-party attributions including Batfish and Pybatfish, which are referenced externally under Apache-2.0 and not redistributed in this repository).
