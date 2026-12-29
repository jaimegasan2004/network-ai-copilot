# Architecture — `nac_validator` (`v0.1.0`)

`nac_validator` is structured as a modular Python package separating **input schema validation**, **Batfish session orchestration**, **pure deterministic policy evaluation**, **completeness gating**, and **transactional multi-format reporting**.

---

## 1. Module Breakdown

| Module | Responsibility | External I/O |
|---|---|---|
| `nac_validator/models.py` | Strict JSON loader & schema validator (`ValidationConfig`, `InventorySpec`, `CompletenessRules`, `PolicySpec`, `ExpectedAclSpec`). Rejects duplicate/unknown keys, non-canonical types, non-real booleans, invalid IPv4 addresses, unsupported protocols (MVP guarantees `TCP` and `ICMP` only), and out-of-range `max_traces` (`1..1024`). | Reads policy JSON file only |
| `nac_validator/completeness.py` | Pure completeness & parse-quality gate applied symmetrically to **both** reference and candidate snapshots (`required_nodes`, `required_filters` `in`/`out`, `required_connected_hosts`, `fileParseStatus`, `parseWarning`, `initIssues`, `undefinedReferences`). | None (pure data) |
| `nac_validator/evaluator.py` | Pure deterministic three-state policy evaluator (`PASS` / `FAIL` / `UNKNOWN`), strict flow-identity checker, ECMP coverage evaluator, structured ACL attribution verifier (`any_filter` vs. `specific_acl`), 9-transition classifier, and global verdict synthesizer. | None (pure data) |
| `nac_validator/engine.py` | Batfish/Pybatfish integration restricted to loopback hosts (`127.0.0.1`, `localhost`, `::1`). Stages immutable private snapshot copies before hashing/uploading, verifies post-init staging integrity, creates isolated ephemeral networks (`<net>__<run_id>`) and snapshots (`ref__*` / `cand__*`) cleaned in `finally`, extracts structured multi-trace hops/ACL steps, executes differential queries (`differentialReachability`, `compareFilters`, `routes`, `interfaceProperties` including `Incoming_Filter_Name`/`Outgoing_Filter_Name`), and computes deterministic SHA-256 fingerprints. | Local Batfish REST API + temp staging dir |
| `nac_validator/html_report.py` | Read-only, self-contained HTML5 report generator driven strictly by the engine's JSON output. Zero external dependencies, strict CSP (`default-src 'none'`), systematic `html.escape(..., quote=True)`, safe `<script type="application/json">` serialization, zero `innerHTML`/`eval`/inline handlers, deterministic output excluding ephemeral metadata. | None (pure string rendering) |
| `nac_validator/reporting.py` | Safe filename stem validator (blocks traversal, control chars, reserved Windows device names), path confinement check, Markdown renderer with JSON/HTML parity, and transactional publication using a per-stem exclusive lockfile (`O_CREAT\|O_EXCL`), non-overwriting exclusive creation (`os.link`/`O_CREAT\|O_EXCL`) for `overwrite=False`, and `.bak` backup + reverse rollback for `overwrite=True`. | Writes output triplet inside `--out-dir` |
| `nac_validator/cli.py` | User-facing CLI (`python -m nac_validator`) performing pre-flight validation (host, stem, overwrite conflict, paths, JSON schema) before contacting Batfish, emitting differentiated exit codes (`0`/`1`/`2`/`3`/`4`) and stale-report warnings if an `--overwrite` run fails before commit. | CLI stdin/stdout/stderr |

---

## 2. Core Engineering Invariants

1. **Three-state honesty (`PASS` / `FAIL` / `UNKNOWN`):** Uncertainty (incomplete snapshot, parse warnings, truncated ECMP traces without a conclusive counterexample, missing/mismatched effective flow header, `NO_ROUTE` on a `deny` policy, unrelated ACL blocking before `expected_acl`, or failed differential query) **never** produces `PASS`.
2. **All 9 transitions modeled explicitly:** Every policy carries independent `reference.status` and `candidate.status`, classified across all 9 `(PASS / FAIL / UNKNOWN)²` pairs. A `PASS` candidate paired with an `UNKNOWN` reference yields global `UNKNOWN` (`UNKNOWN_REFERENCE_POLICY_INDETERMINATE`) while still reporting `candidate_compliance_status = "PASS"`.
3. **Coexistence of impacts:** Regressions (`NEW_REGRESSION`), fixes (`REMEDIATED`), preexisting failures (`PREEXISTING_VIOLATION`), and uncertainties (`INDETERMINATE_*`) are reported simultaneously; a demonstrated candidate `FAIL` always yields global `FAIL` while preserving recorded uncertainties.
4. **Honest scope wording:** Absence of observed diffs within the queried scope is reported as `PASS_NO_OBSERVED_DIFF_IN_SCOPE`, never as an absolute claim of zero network-wide impact.
5. **Determinism separation:** Ephemeral execution metadata (`run_id`, `batfish_network_id`, `*_snapshot_id`, `timings_seconds`) is isolated in `metadata` and excluded from `result`, `deterministic_sha256`, Markdown, and HTML so consecutive runs on identical inputs yield byte-for-byte identical `result`, Markdown, and HTML.

---

## 3. Data Integrity & Concurrency Model

- **Snapshot Staging & Fingerprints (`engine.py`):** Both input directories are copied to a private temporary directory before hashing and before `bf.init_snapshot()`. Both the full staged directory fingerprint (`*_snapshot_sha256`) and the exact Batfish-parsed file subset fingerprint (`*_analyzed_files_sha256`, derived from `fileParseStatus`) are recorded. A post-init hash check aborts with `BatfishOperationalError` if the staged copy changed during upload.
- **Transactional Publication (`reporting.py`):**
  - Acquires `.<stem>.nac.lock` via kernel-atomic `O_CREAT | O_EXCL`.
  - With `overwrite=False`: fails fast with `FileExistsError` if locked or if any destination exists; publishes via `os.link` (never overwrites) and deletes already-linked files if a later step fails.
  - With `overwrite=True`: backs up existing destinations to `.bak` (`fsync`), replaces via `os.replace`, and restores `.bak` in reverse order if any step fails (surfacing an explicit chained `OSError` if rollback itself encounters an I/O error).
