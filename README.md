# Network AI Copilot — Offline Differential Network Change Validator & Deterministic Explainer (`v0.2.0`)

**Offline network change validation, security policy verification, and deterministic read-only report explanation using Batfish and Python.**  
Evaluates network configuration snapshots before deployment with **three-state verdicts (`PASS` / `FAIL` / `UNKNOWN`)**, **full ECMP multipath coverage**, **explicit ACL block attribution**, **atomic JSON/Markdown/HTML reporting**, **SHA-256 integrity and consistency fingerprints**, and the new **exclusively deterministic `nac_validator explain` subcommand** (bilingual EN/ES, zero generative backends, zero GPU, zero network calls).

> **Project status (`v0.2.0` — Audited Release):** Preserves **8/8 core validation modules byte-for-byte identical** to the independently audited `v0.1.0` core (`__version__ = "0.2.0"`), adding the read-only deterministic `explain` subcommand backed by `EvidenceStore` integrity/consistency verification, `StructuredClaim` + `VerifiedTemplateRenderer` (EN/ES), and `AntiHallucinationGuardrail`.  
> **100 % Deterministic (Zero Generative Backends):** Neither the validation engine nor the `explain` subcommand incorporates any LLM, SLM, or generative backend at runtime (`0 EUR`, `0 GPU`, `0` external API calls, `0` network sockets in `explain`). This release is an **offline static-analysis tool**, **not** a production-certified or multi-vendor platform — see [Limitations & Scope](docs/LIMITATIONS_AND_SCOPE.md).  
> **Integrity Note:** SHA-256 hashes (`deterministic_sha256` and input fingerprints) verify **integrity and consistency** (detecting accidental corruption or unsynchronized edits); they do **not** provide cryptographic authenticity against an adversary with local write access who rewrites a file and recomputes its hash.

---

## Why This Project Exists

Standard diff checks and single-path reachability tests routinely miss subtle network regressions:

1. **`diff == 0` does not mean compliant:** an unchanged misconfiguration can silently violate security policy.
2. **Single-path checks hide partial ECMP failures:** if 1 of 3 equal-cost OSPF paths drops HTTP traffic due to a rogue ingress ACL, naive reachability checks can still report the destination as reachable.
3. **`NO_ROUTE` is not proof of ACL enforcement:** traffic dying due to a broken OSPF route does not prove that a security ACL actually blocks it.
4. **Incomplete snapshots cause false confidence:** missing router configs or syntax parse warnings can silently mask broken paths unless gated on *both* reference and candidate snapshots.
5. **Attribution matters:** a packet dropped by an upstream transit ACL before reaching the required perimeter firewall/router ACL does not prove the perimeter ACL is correctly configured.
6. **Explainability without hallucination risk:** engineers want fast conversational Q&A over dense JSON validation reports without delegating security verdicts to probabilistic LLMs that can hallucinate routers or flip `FAIL` into `PASS`.

`nac_validator` enforces strict engineering invariants so uncertainty **never** silently turns into `PASS`.

---

## Key Capabilities (`v0.2.0`)

### Deterministic Validation Core (Byte-Identical to Audited `v0.1.0`)
- **Engine/Data Separation:** Zero hardcoded hostnames, interfaces, IP addresses, or ACL names; all inventory, completeness rules, and policies live in external, strictly validated JSON files (`TCP` and `ICMP`).
- **Three-State Verdict Model (`PASS` / `FAIL` / `UNKNOWN`):** Implements all 9 `(PASS / FAIL / UNKNOWN)²` reference-to-candidate transitions, explicitly separating **absolute candidate compliance** from **change impact** (`NEW_REGRESSION`, `REMEDIATED`, `PREEXISTING_VIOLATION`, `UNCHANGED_COMPLIANT`, and `INDETERMINATE_*`).
- **Full ECMP Coverage Verification:** Tracks retrieved vs. available traces (`TraceCount`) up to a bounded configurable `max_traces` (`1..1024`), prevents `PASS` on truncated or inconsistent trace sets, and still flags conclusive counterexamples as `FAIL`.
- **Structured ACL Block Attribution:** Distinguishes general filter blocking (`deny_mode: "any_filter"`) from specific point enforcement (`deny_mode: "specific_acl"` specifying `node`, `interface`, `filter_name`, and `direction`).
- **Completeness & Parse Quality Gate (Both Snapshots):** Checks required nodes, connected L3 hosts, required `in`/`out` filters, `fileParseStatus`, `parseWarning`, `initIssues`, and `undefinedReferences` on both reference and candidate snapshots.
- **Self-Contained Local HTML Reports:** Read-only HTML5 dashboards generated directly from the engine's JSON output — zero external CDNs, strict Content-Security-Policy (`default-src 'none'`), verified XSS resistance in Chromium, interactive policy filtering, hop-by-hop ECMP path views, ACL block indicators, and deterministic SHA-256 fingerprints.
- **Hardened Local CLI & Transactional Output:** Restricts Batfish connections strictly to loopback (`127.0.0.1`, `localhost`, `::1`), blocks path traversal and reserved Windows filenames, enforces per-stem exclusive locking (`O_CREAT|O_EXCL`) with rollback on multi-file publication errors, freezes snapshots in private staging before hashing/upload, and differentiates exit codes (`0=PASS`, `1=Input/Safety Error`, `2=FAIL`, `3=UNKNOWN`, `4=Operational Error`).

### New in `v0.2.0` — Exclusively Deterministic `explain` Subcommand
- **Read-Only Report Q&A (`python -m nac_validator explain`):** Explains existing `nac_validator` JSON reports in **English or Spanish** (`--lang auto|en|es`), returning Markdown or machine-readable JSON (`--format markdown|json`).
- **Safe Abstention, Mixed-Scope & Unmatched-Entity Handling:** Abstains cleanly (`OUT_OF_SCOPE`) on unrecognized or out-of-scope questions without relying solely on a growing blocklist (reserving `EXECUTIVE_SUMMARY` strictly for explicit or default summary requests), splits mixed questions into verified offline answers plus explicit partial abstention (`PARTIAL_OUT_OF_SCOPE`), and explicitly notifies callers when a requested node, policy, filter, or IP does not exist in the report without presenting it as an existing entity.
- **Strict Separation of Output Sections:** Every response separates (1) **Deterministic Verdict (Immutable)**, (2) **Verified Facts** bound to exact `json_path` evidence, (3) **Technical Interpretation** rendered strictly from audited bilingual templates (`StructuredClaim` + `VerifiedTemplateRenderer`), (4) **Non-Binding Recommendations**, and (5) **Methodological Limitations**.
- **Integrity & Consistency Gate (`EvidenceStore`):** Rejects duplicate JSON keys, duplicate policy IDs, non-boolean string coercions, cross-field inconsistencies (e.g., forged `PASS` over `FAIL` policies), and `metadata.deterministic_sha256` mismatches (`exit code 1`).
- **Defense-in-Depth Guardrail (`AntiHallucinationGuardrail`):** Verifies verdict envelope immutability, exact `json_path` and strict typed values, clause-scoped semantic contradiction checks, entity/port whitelist grounding, recursive indirect prompt-injection scanning across all report strings, and direct prompt-injection refusal.
- **Zero Generative Backends / Zero Network:** Built 100 % on the Python standard library with no LLM/SLM adapters and no HTTP/socket imports inside `nac_validator/copilot/`.

---

## Visual Preview (Self-Contained HTML Reports)

All three pre-generated reports from real local Batfish runs are included in [`demos/`](demos/) and can be opened offline in any browser or queried immediately with `nac_validator explain`:

| Scenario | Verdict | Validation CLI Exit | Key Engineering Signal |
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
       ├── <stem>.json   (Structured source of truth) ─────────────────────┐
       ├── <stem>.md     (Human-readable audit summary)                    │
       └── <stem>.html   (Self-contained read-only dashboard)              │
                                                                           ▼
                         [Deterministic `explain` Subcommand (nac_validator/copilot/)]
                         Read-Only EvidenceStore (SHA-256 & cross-field integrity)
                         → Bilingual Rule Router (EN/ES) → StructuredClaim Catalog
                         → VerifiedTemplateRenderer → AntiHallucinationGuardrail
                         → Auditable Markdown or JSON Explanation (0 LLM / 0 Network)
```

For full module-level design details, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Quickstart (100 % Local, $0 Cost)

### Try `nac_validator explain` immediately (zero Docker required)
```bash
python -m nac_validator explain \
  --report demos/demo_02_scenario11_ecmp_fail.json \
  --question "Can I deploy this change and what happened on core-b?"
```

### Run full offline network change validation (local Batfish required)
#### 1. Start Batfish locally (loopback only)
```bash
docker run -d --name nac-batfish-local \
  -p 127.0.0.1:9996:9996 \
  -p 127.0.0.1:9997:9997 \
  batfish/batfish@sha256:7909378197c5a3974f2e8180af58cef0ca17b74d1cd9ba39f2d1fddb64737e55
```

#### 2. Create a Python virtual environment and install pinned dependencies
```bash
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements-lock.txt
```

#### 3. Validate a network change and explain the generated report
```bash
python -m nac_validator \
  --reference topologies/branch_ecmp/ref_ecmp_ok \
  --candidate topologies/branch_ecmp/cand_ecmp_partial_block \
  --policy policies/branch_ecmp_policy.json \
  --out-dir ./out \
  --stem ecmp_partial_check

python -m nac_validator explain \
  --report ./out/ecmp_partial_check.json \
  --question "Why did B2_HTTP_ALLOW fail and what changed in interface filters?"
```
Validation exits with code **`2` (`FAIL`)** and writes `./out/ecmp_partial_check.{json,md,html}`. The `explain` subcommand exits with code **`0`** and outputs a deterministic explanation grounded in the JSON evidence.

### Run the offline unit test suite (no Docker required)
```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

---

## Documentation Index

- **[Architecture](docs/ARCHITECTURE.md):** Package layout, deterministic `copilot/` subpackage design, evaluation invariants, transactional publishing, and determinism model.
- **[Installation & Usage](docs/INSTALLATION_AND_USAGE.md):** Full CLI reference for both validation and `explain`, exit codes, PowerShell/Bash examples, and troubleshooting.
- **[Demo Walkthrough](docs/DEMO_WALKTHROUGH.md):** Guided 3-minute demonstration (validation + conversational `explain`) plus extended offline/live exercises.
- **[Verified Results](docs/VERIFIED_RESULTS.md):** Summary of all verified unit, adversarial, unseen bilingual, compatibility, concurrency, rollback, and Chromium XSS results.
- **[Limitations & Scope](docs/LIMITATIONS_AND_SCOPE.md):** Explicit engineering boundaries, offline modeling caveats, deterministic rule-based `explain` limits, SHA-256 scope clarification, and residual operational notes.
- **[AI-Assisted Development Disclosure](docs/AI_ASSISTED_DEVELOPMENT.md):** Transparent documentation of how AI assistance was used alongside human engineering ownership and independent auditing.

---

## Verified Scope & Explicit Limitations

- **Offline static modeling ≠ live production network:** Batfish models configuration files statically; it does not observe physical links, live ARP/MAC tables, hardware TCAM/CPU limits, host firewalls, or application service health.
- **Supported validation scope (`v0.2.0`):** Synthetic Cisco IOS (`version 15.2`), **OSPF (Area 0 and Area 10)**, extended IPv4 ACLs (`in`/`out`), and `TCP` / `ICMP` policies. Multi-vendor configs, BGP, NAT, stateful firewalls, VRFs, L2 switching/STP/VLANs, and IPsec remain out of scope.
- **Exclusively deterministic `explain` subcommand (zero generative backends):** `explain` uses deterministic EN/ES rule routing and audited templates — never an LLM. Unrecognized or out-of-scope questions abstain safely (`OUT_OF_SCOPE`), mixed questions separate verifiable JSON evidence from out-of-scope parts (`PARTIAL_OUT_OF_SCOPE`), and nonexistent requested entities are flagged explicitly without hallucination — see [`docs/LIMITATIONS_AND_SCOPE.md`](docs/LIMITATIONS_AND_SCOPE.md).
- **SHA-256 integrity vs. cryptographic authenticity:** Report and manifest SHA-256 hashes verify **integrity and consistency**, not cryptographic authenticity.
- **AI-assisted development transparency:** AI coding assistants were used during development, testing, and auditing under human ownership and empirical verification — see [`docs/AI_ASSISTED_DEVELOPMENT.md`](docs/AI_ASSISTED_DEVELOPMENT.md).

---

## License & Attribution

Copyright © 2026 **Jaime García Sánchez**.  
Licensed under the **[Apache License, Version 2.0](LICENSE)** (see also [`NOTICE`](NOTICE) for third-party attributions including Batfish and Pybatfish, which are referenced externally under Apache-2.0 and not redistributed in this repository).
