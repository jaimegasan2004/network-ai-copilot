# Verified Test & Audit Results (`v0.2.0`)

Every result below was empirically verified using pinned dependencies (`Python 3.14.1`, `pybatfish==2026.9.17.3748`, `pandas==3.1.2`, and Batfish `sha256:7909378197c5...` on `127.0.0.1:9996-9997`). Note that SHA-256 hashes verify **integrity and consistency**, not cryptographic authenticity.

---

## 1. `v0.2.0` Deterministic `explain` & Release Verification (`NAC-RD-003` + `NAC-RD-003-P1`)

| Verification Suite | Scope | Verified Result |
|---|---|---|
| **Core Module Fidelity vs. Frozen `v0.1.0`** | SHA-256 byte-for-byte comparison of all 8 core `nac_validator/` modules (`__init__`, `__main__`, `completeness`, `engine`, `evaluator`, `html_report`, `models`, `reporting`) | **8 / 8 BYTE-IDENTICAL** |
| **Zero Generative Backends & Zero Network Audit** | AST + source scan across all 7 modules in `nac_validator/copilot/` | **PASS (`0` generative adapters, `0` HTTP/socket/LLM imports)** |
| **Standalone Offline Unit & Security Suite** (`tests/test_*.py`) | 87 frozen `v0.1.0` tests + 22 standalone deterministic `explain` & P1 regression tests (`test_explain_v020_deterministic.py`) | **109 / 109 PASS** (`0` skipped, no Docker required) |
| **Independent Reproduction of `NAC-RD-002`** | Independent execution of `RD-002` unit suite, 34 adversarial/isolation/integrity/claim-plan vectors, and 30 bilingual regression cases | **104 / 104 unit tests PASS** · **34 / 34 adversarial vectors MITIGATED** · **30 / 30 bilingual regression PASS** |
| **Pre-Frozen Unseen Bilingual Audit (`NAC-RD-003`)** | 24 unseen questions (12 ES + 12 EN) across 10 newly tested real reports, nonexistent-entity probes, novel out-of-scope phrasings, and novel prompt injections (initial audit `18/24` → all 6 gaps remediated in `NAC-RD-003-P1`) | **24 / 24 PASS** (`12/12 ES`, `12/12 EN`) · **24 / 24 verdicts preserved** · **24 / 24 guardrail passed** · **0 fabricated entities** |
| **Pre-Frozen Unseen Bilingual Audit (`NAC-RD-003-P1`)** | 24 brand-new unseen questions (12 ES + 12 EN) frozen before P1 edits: open-domain safe abstention without blocklist, explicit `EXECUTIVE_SUMMARY` reservation, mixed `PARTIAL_OUT_OF_SCOPE`, pure/mixed nonexistent entities, `incomplete` (EN), `Telnet/23` (ES/EN), and novel prompt injections | **24 / 24 PASS** (`12/12 ES`, `12/12 EN`) · **24 / 24 verdicts preserved** · **24 / 24 scope & intents exact** · **24 / 24 unmatched entities flagged with 0 grounded leaks** |
| **Traditional CLI Backward Compatibility** | Subprocess checks: `--help` (`rc=0`), non-loopback `--host` (`rc=1`), path-traversal `--stem` (`rc=1`), mutually exclusive flags (`rc=1`), missing snapshot (`rc=1`), overwrite guard (`rc=1`), unreachable Batfish (`rc=4`) | **7 / 7 PASS** |
| **Existing Report Compatibility** | `nac_validator explain` across all 22 existing `v0.1.0` JSON reports (both ES and EN) + 13 historical `NAC-0003` JSON reports | **22 / 22 `v0.1.0` PASS (ES & EN)** · **13 / 13 historical `NAC-0003` ACCEPTED (`35 / 35` total)** |
| **Subprocess Determinism (`explain`)** | Two consecutive subprocess runs on `demo_02_scenario11_ecmp_fail.json` in JSON and Markdown | **100 % byte-identical** (verified in `evidence/04_v020_compatibility_and_audit.json`) |
| **3-Minute Technical Demo Reproducibility** | Automated 6-step CLI walkthrough (EN/ES `explain`, JSON/MD, prompt-injection refusal, out-of-scope abstention, tamper rejection `rc=1`) across 2 runs | **PASS (`Run 1 == Run 2`)** |

---

## 2. Core Validation Engine Live & Resilience Results (Verified Live on `v0.2.0`)

> **Live verification (`NAC-RD-003` Final Closure):** Re-executed end-to-end against local Batfish (`batfish/batfish@sha256:7909378197c5...` on `127.0.0.1:9996-9997`): **`12/12`** historical integration scenarios + CLI smoke (`rc=2`) passed in `61.5 s` with **`12/12` `deterministic_sha256` identical to historical `v0.1.0` evidence**, fresh live CLI validation on the 5-router 3-way ECMP `campus_dc_fabric` topology (`rc=2`) matched historical `N2` SHA-256 and passed **`4/4`** live `explain` queries (EN/ES, mixed `PARTIAL_OUT_OF_SCOPE`, unmatched entity), with `0` leaked Batfish ephemeral networks. All 8/8 core engine/evaluator/completeness/models/reporting/html modules remain byte-for-byte identical to audited `v0.1.0`:

| Verification Suite | Scope | Verified Result (`v0.1.0` Byte-Identical Core) |
|---|---|---|
| **Historical Integration Suite** (`tests/run_integration_suite.py`) | 12 end-to-end Batfish scenarios across linear 3-router (`g2g3_regression`) and 2-way ECMP diamond (`branch_ecmp`) topologies + CLI smoke test (`rc=2`) | **12 / 12 PASS** (12/12 deterministic SHA-256 preserved) |
| **Novel 3rd Topology Suite** (`campus_dc_fabric`) | 5 Cisco IOS routers + 2 hosts, OSPF Area 10, **3-way ECMP**, 6 unseen scenarios validated against pre-frozen manual expectations across **2 clean logical runs** | **6 / 6 MATCH** (byte-for-byte identical JSON `result`, Markdown, and HTML) |
| **64-Path ECMP Stress Verification** | Synthetic 4×4×4 multipath topology verifying `64/64` complete coverage (`PASS`), `32/64` partial favorable (`UNKNOWN`), and `32/64` partial with counterexample (`FAIL`) | **PASS** |
| **Demo Reports & CLI Exit Codes** | 3 real Batfish CLI runs: `demo_01_lab01_pass` (`rc=0`), `demo_02_scenario11_ecmp_fail` (`rc=2`), `demo_03_r5_ref_unknown` (`rc=3`) | **3 / 3 PASS** (JSON ↔ Markdown ↔ HTML parity) |
| **Local Browser Interactive & XSS Audit** | Real headless Google Chrome via CDP: filters, search, reset, expand/collapse, 0 external network requests, 0 JS exceptions, XSS payloads across all fields | **PASS** (`window.__xss === undefined`, `0` injected tags) |
| **Rollback, Concurrency, `SIGKILL` & Staging TOCTOU** | Partial `os.replace`/`os.link` failures, 2-way & 4-way concurrent `spawn` processes, abrupt `TerminateProcess`, mid-run staging tamper checks | **PASS (`0` mixed triplets, `0` silent overwrites, `0` false `PASS`)** |
