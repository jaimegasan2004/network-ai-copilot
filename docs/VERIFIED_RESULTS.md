# Verified Test & Audit Results (`v0.1.0`)

Every result below was reproduced on the exact frozen `nac_validator` package (`v0.1.0`) using pinned dependencies (`Python 3.14.1`, `pybatfish==2026.9.17.3748`, `pandas==3.1.2`, and Batfish `sha256:7909378197c5...` on `127.0.0.1:9996-9997`).

---

## 1. Automated Suite Summary

| Verification Suite | Scope | Result |
|---|---|---|
| **Offline Unit & Security Suite** (`tests/test_*.py`) | Evaluator 3-state logic, completeness gate, snapshot isolation, 18 invalid JSON cases, ECMP coverage & flow identity, ACL attribution, 9 transitions, HTML parity & XSS, path traversal, host guard, rollback, concurrency, staging integrity | **87 / 87 PASS** |
| **Historical Integration Suite** (`tests/run_integration_suite.py`) | 12 end-to-end Batfish scenarios across linear 3-router (`g2g3_regression`) and 2-way ECMP diamond (`branch_ecmp`) topologies + CLI smoke test (`rc=2`) | **12 / 12 PASS** (12/12 deterministic SHA-256 preserved) |
| **Novel 3rd Topology Suite** (`campus_dc_fabric`) | 5 Cisco IOS routers + 2 hosts, OSPF Area 10, **3-way ECMP**, 6 unseen scenarios validated against pre-frozen manual expectations across **2 clean logical runs** | **6 / 6 MATCH** (byte-for-byte identical JSON `result`, Markdown, and HTML across runs) |
| **64-Path ECMP Stress Verification** | Synthetic 4×4×4 multipath topology verifying `64/64` complete coverage (`PASS`), `32/64` partial favorable (`UNKNOWN`, never `PASS`), and `32/64` partial with counterexample (`FAIL`) | **PASS** |
| **Demo Reports & CLI Exit Codes** | 3 real Batfish CLI runs: `demo_01_lab01_pass` (`rc=0`), `demo_02_scenario11_ecmp_fail` (`rc=2`), `demo_03_r5_ref_unknown` (`rc=3`) | **3 / 3 PASS** (JSON ↔ Markdown ↔ HTML parity) |
| **Local Browser Interactive & XSS Audit** | Real headless Google Chrome via CDP: interactive filters, search, reset, expand/collapse, evidence jump, 0 external network requests, 0 JS exceptions, and injected `<script>`/`<img onerror>`/`<svg onload>` across all report fields | **PASS** (`window.__xss === undefined`, `0` injected tags) |

---

## 2. Resilience, Concurrency & Integrity Verification

| Stress Vector | Experimental Setup | Verified Outcome |
|---|---|---|
| **Partial write failure & rollback (`overwrite=True`)** | Injected `PermissionError` on 2nd and 3rd `os.replace` over existing `RUN1_PASS` triplet | Exact byte-for-byte rollback to `RUN1_PASS` across JSON/MD/HTML; `0` mixed runs, `0` leftover `.tmp`/`.bak`/`.lock` files. |
| **Double failure (commit + rollback)** | Injected `PermissionError` on both commit and rollback | Raises explicit chained `OSError` reporting rollback error (never silently succeeds). |
| **Partial write failure (`overwrite=False`)** | Injected `PermissionError` on 2nd and 3rd `os.link` | Automatic cleanup; `0` orphan files left on disk. |
| **Multi-process concurrency (`overwrite=False`)** | `10` trials × 2 concurrent `spawn` processes + `6` trials × 4 concurrent `spawn` processes synced via `Barrier` on same `--stem` | **100 % strict mutual exclusion:** exactly `1` `SUCCESS` and `N-1` `FileExistsError` in every trial; `0` silent overwrites, `0` mixed triplets, `0` residual locks. |
| **Multi-process concurrency (`overwrite=True`)** | `6` trials × 2 concurrent `spawn` processes on same `--stem` | **6 / 6** cleanly serialized without cross-run interleaving (`0` mixed triplets). |
| **Abrupt termination (`TerminateProcess` / `SIGKILL`)** | Child process killed abruptly while holding `.<stem>.nac.lock` | Existing report remains 100 % uncorrupted; subsequent runs fail closed naming `.crit.nac.lock`; deleting stale lock restores normal operation cleanly. |
| **Snapshot TOCTOU & analyzed-file fingerprints** | Source directory mutated mid-run during `init_snapshot(ref)`; staged copy tampered during `init_snapshot(cand)`; extra non-config file added in root | Source mutation isolated by frozen staging (`recorded_hash` matches analyzed material); staged tampering aborts with `BatfishOperationalError`; extra root file changes `*_snapshot_sha256` while `*_analyzed_files_sha256` remains identical (`7/7` parsed files). |
| **Zero hardcoding audit** | Static scan of `nac_validator/*.py` for topology hostnames, IPs, and ACL names | **0 matches (`clean = True`)**. |
