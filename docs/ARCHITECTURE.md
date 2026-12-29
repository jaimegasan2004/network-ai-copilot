# Architecture — `nac_validator` (`v0.2.0`)

`nac_validator` is structured as a modular Python package separating **input schema validation**, **Batfish session orchestration**, **pure deterministic policy evaluation**, **completeness gating**, **transactional multi-format reporting**, and (new in `v0.2.0`) an **exclusively deterministic, read-only `explain` subpackage (`nac_validator/copilot/`)**.

---

## 1. Module Breakdown

### 1.1 Core Validation Engine (8/8 Modules Byte-Identical to Audited `v0.1.0`)

| Module | Responsibility | External I/O |
|---|---|---|
| `nac_validator/models.py` | Strict JSON loader & schema validator (`ValidationConfig`, `InventorySpec`, `CompletenessRules`, `PolicySpec`, `ExpectedAclSpec`). Rejects duplicate/unknown keys, non-canonical types, non-real booleans, invalid IPv4 addresses, unsupported protocols (`TCP` and `ICMP` only), and out-of-range `max_traces` (`1..1024`). | Reads policy JSON file only |
| `nac_validator/completeness.py` | Pure completeness & parse-quality gate applied symmetrically to **both** reference and candidate snapshots (`required_nodes`, `required_filters` `in`/`out`, `required_connected_hosts`, `fileParseStatus`, `parseWarning`, `initIssues`, `undefinedReferences`). | None (pure data) |
| `nac_validator/evaluator.py` | Pure deterministic three-state policy evaluator (`PASS` / `FAIL` / `UNKNOWN`), strict flow-identity checker, ECMP coverage evaluator, structured ACL attribution verifier (`any_filter` vs. `specific_acl`), 9-transition classifier, and global verdict synthesizer. | None (pure data) |
| `nac_validator/engine.py` | Batfish/Pybatfish integration restricted to loopback hosts (`127.0.0.1`, `localhost`, `::1`). Stages immutable private snapshot copies before hashing/uploading, verifies post-init staging integrity, creates isolated ephemeral networks (`<net>__<run_id>`) and snapshots (`ref__*` / `cand__*`) cleaned in `finally`, extracts structured multi-trace hops/ACL steps, executes differential queries (`differentialReachability`, `compareFilters`, `routes`, `interfaceProperties` including `Incoming_Filter_Name`/`Outgoing_Filter_Name`), and computes deterministic SHA-256 integrity/consistency fingerprints. | Local Batfish REST API + temp staging dir |
| `nac_validator/html_report.py` | Read-only, self-contained HTML5 report generator driven strictly by the engine's JSON output. Zero external dependencies, strict CSP (`default-src 'none'`), systematic `html.escape(..., quote=True)`, safe `<script type="application/json">` serialization, zero `innerHTML`/`eval`/inline handlers, deterministic output excluding ephemeral metadata. | None (pure string rendering) |
| `nac_validator/reporting.py` | Safe filename stem validator (blocks traversal, control chars, reserved Windows device names), path confinement check, Markdown renderer with JSON/HTML parity, and transactional publication using a per-stem exclusive lockfile (`O_CREAT\|O_EXCL`), non-overwriting exclusive creation (`os.link`/`O_CREAT\|O_EXCL`) for `overwrite=False`, and `.bak` backup + reverse rollback for `overwrite=True`. | Writes output triplet inside `--out-dir` |
| `nac_validator/cli.py` | User-facing CLI (`python -m nac_validator`). Dispatches `python -m nac_validator explain ...` cleanly to `nac_validator.copilot.cli_explain.run_explain_cli` (+6 lines) while keeping 100 % backward compatibility with traditional validation flags and differentiated exit codes (`0`/`1`/`2`/`3`/`4`). | CLI stdin/stdout/stderr |

### 1.2 Deterministic Explanation Subpackage (`nac_validator/copilot/`, 100 % Python Stdlib)

The `v0.2.0` release intentionally includes **zero generative backends, zero LLM/SLM adapters, and zero HTTP/socket imports** inside `nac_validator/copilot/`.

| Module | Responsibility | External I/O |
|---|---|---|
| `nac_validator/copilot/evidence_store.py` | Read-only JSON loader rejecting duplicate JSON keys (`object_pairs_hook`), duplicate policy IDs, and non-boolean coercions; verifies `metadata.deterministic_sha256` integrity/consistency against canonical `result` plus cross-field consistency across `summary`, `policies`, and `completeness`; constructs an immutable frozen `VerdictEnvelope` and structured `EntityWhitelist`. | Reads existing JSON report only (read-only) |
| `nac_validator/copilot/claims.py` | Defines the closed `StructuredClaim` data model (explicit polarity, `mandatory` anchor flag, typed `slots`, `evidence_paths`), audited bilingual templates (`TEMPLATES_ES` / `TEMPLATES_EN`), `VerifiedTemplateRenderer`, and `apply_claim_plan()` (rejects unknown claim IDs and unconditionally preserves mandatory verdict anchors). | None (pure deterministic rendering) |
| `nac_validator/copilot/synthesizer.py` | Defines `BaseSynthesizerAdapter`, `CandidateSynthesis`, `AdapterRuntimeError`, and the exclusively deterministic `DeterministicGroundedAdapter` (`deterministic=True`, `network_invoked=False`). Contains zero network or generative-model code. | None |
| `nac_validator/copilot/guardrail.py` | Defense-in-depth `AntiHallucinationGuardrail`: verifies verdict envelope immutability, non-empty sections, exact `json_path` and strict typed values (`True != 1`), Unicode/Markdown normalization, clause-scoped semantic contradiction detection, bidirectional policy contradiction checks, auto-deployment authorization blocking, entity/port whitelist grounding, and recursive indirect prompt-injection scanning across all report strings. | None (pure deterministic checks) |
| `nac_validator/copilot/engine.py` | `CopilotEngine`: ES/EN language detection, direct prompt-injection refusal, safe abstention (`OUT_OF_SCOPE`) for both explicit out-of-scope topics and unrecognized open-domain queries (without forcing `EXECUTIVE_SUMMARY`), mixed-scope splitting (`PARTIAL_OUT_OF_SCOPE`), explicit unmatched-entity reporting (`UNMATCHED_ENTITY_QUERY` / `unmatched_requested_entities` without echoing nonexistent tokens into grounded facts/claims), multi-intent deterministic routing (`CHANGE_READINESS`, `POLICY_DETAIL` including `Telnet/23`, `NODE_DETAIL`, `ACL_BLOCK_ATTRIBUTION`, `REGRESSIONS_AND_FAILURES`, `ECMP_COVERAGE_AND_PATHS`, `UNKNOWN_AND_UNCERTAINTY` including English `incomplete`, `DIFFERENTIAL_CHANGES`, `PROVENANCE_AND_METADATA`, `RECOMMENDATIONS`, `EXECUTIVE_SUMMARY`), structured claim construction, guardrail verification, and Markdown/JSON rendering. | None |
| `nac_validator/copilot/cli_explain.py` | CLI handler for `python -m nac_validator explain --report <path> [--question ...] [--format markdown\|json] [--lang auto\|es\|en]`. Strictly invokes `DeterministicGroundedAdapter` only; returns exit codes `0` (OK), `1` (input/schema/integrity error), or `4` (unexpected operational error). | CLI stdout/stderr + read-only JSON file |

---

## 2. Core Engineering Invariants

1. **Single Authority for Verdicts:** Only the deterministic validation core (`nac_validator` + Batfish) decides `PASS` / `FAIL` / `UNKNOWN`. The `explain` subcommand operates strictly read-only over frozen JSON reports and can never mutate verdicts or auto-authorize deployments.
2. **Three-State Honesty (`PASS` / `FAIL` / `UNKNOWN`):** Uncertainty (incomplete snapshot, parse warnings, truncated ECMP traces without a conclusive counterexample, missing/mismatched effective flow header, `NO_ROUTE` on a `deny` policy, unrelated ACL blocking before `expected_acl`, or failed differential query) **never** produces `PASS`.
3. **All 9 Transitions Modeled Explicitly:** Every policy carries independent `reference.status` and `candidate.status`, classified across all 9 `(PASS / FAIL / UNKNOWN)²` pairs.
4. **Coexistence of Impacts:** Regressions (`NEW_REGRESSION`), fixes (`REMEDIATED`), preexisting failures (`PREEXISTING_VIOLATION`), and uncertainties (`INDETERMINATE_*`) are reported simultaneously.
5. **Determinism Separation:** Ephemeral execution metadata (`run_id`, `batfish_network_id`, `*_snapshot_id`, `timings_seconds`) is isolated in `metadata` and excluded from `result`, `deterministic_sha256`, Markdown, HTML, and `explain` outputs so consecutive runs on identical inputs yield byte-for-byte identical outputs.

---

## 3. Data Integrity, Consistency & Concurrency Model

- **SHA-256 Scope Clarification:** SHA-256 fingerprints (`deterministic_sha256`, `*_snapshot_sha256`, `*_analyzed_files_sha256`, and release manifests) verify **data integrity and consistency** (detecting accidental corruption, truncation, or unsynchronized edits). They do **not** provide cryptographic authenticity against an attacker with local write access who modifies all fields consistently and recomputes the hash; cryptographic authenticity would require an external digital signature or HMAC key.
- **Snapshot Staging & Fingerprints (`engine.py`):** Both input directories are copied to a private temporary directory before hashing and before `bf.init_snapshot()`. Both the full staged directory fingerprint (`*_snapshot_sha256`) and the exact Batfish-parsed file subset fingerprint (`*_analyzed_files_sha256`, derived from `fileParseStatus`) are recorded. A post-init hash check aborts with `BatfishOperationalError` if the staged copy changed during upload.
- **Transactional Publication (`reporting.py`):**
  - Acquires `.<stem>.nac.lock` via kernel-atomic `O_CREAT | O_EXCL`.
  - With `overwrite=False`: fails fast with `FileExistsError` if locked or if any destination exists; publishes via `os.link` (never overwrites) and deletes already-linked files if a later step fails.
  - With `overwrite=True`: backs up existing destinations to `.bak` (`fsync`), replaces via `os.replace`, and restores `.bak` in reverse order if any step fails.
- **Read-Only Report Verification (`copilot/evidence_store.py`):** Before answering any question, `explain` recomputes the canonical SHA-256 of `result` and checks cross-field invariants between `result.summary`, `result.policies`, and `result.completeness`, exiting with code `1` on mismatch or tampering.
