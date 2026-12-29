# Installation & Usage Guide (`v0.1.0`)

---

## 1. Prerequisites

- **Python 3.12+** (verified on **Python 3.14.1**).
- **Docker** (Docker Desktop / Docker Engine) running locally with ~1.5–2 GiB RAM available for Batfish's JVM.
- **Zero paid APIs or cloud accounts required.**

---

## 2. Local Setup

### Step 1 — Start Batfish strictly on `127.0.0.1`
Pull and start the pinned Batfish image (Apache License 2.0), binding ports **only** to loopback so it is never exposed on your LAN:

```bash
docker run -d --name nac-batfish-local \
  -p 127.0.0.1:9996:9996 \
  -p 127.0.0.1:9997:9997 \
  batfish/batfish@sha256:7909378197c5a3974f2e8180af58cef0ca17b74d1cd9ba39f2d1fddb64737e55
```

Wait ~5–10 seconds for port `127.0.0.1:9996` to accept connections.

### Step 2 — Install Python dependencies in an isolated virtual environment
**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-lock.txt
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-lock.txt
```

---

## 3. Running Validations via CLI

```bash
python -m nac_validator \
  --reference <path/to/reference_snapshot> \
  --candidate <path/to/candidate_snapshot> \
  --policy <path/to/policy.json> \
  --out-dir <path/to/output_dir> \
  --stem <safe_report_name>
```

Each successful run generates three synchronized files atomically inside `--out-dir`:
- `<stem>.json` — Complete structured evidence (source of truth).
- `<stem>.md` — Audit-ready Markdown report.
- `<stem>.html` — Self-contained interactive HTML5 dashboard (open directly in any browser).

### CLI Options Reference

| Flag | Required | Default | Description |
|---|---|---|---|
| `--reference` | Yes | — | Directory containing the baseline snapshot (`configs/`, optional `hosts/`). |
| `--candidate` | Yes | — | Directory containing the proposed candidate snapshot. |
| `--policy` | Yes | — | External JSON file defining inventory, completeness rules, and policies. |
| `--out-dir` | Yes | — | Output directory for JSON, Markdown, and HTML reports. |
| `--stem` | No | `validation_report` | Safe base filename (`[A-Za-z0-9][A-Za-z0-9._-]{0,119}`, no `..`, slashes, colons, or reserved Windows names). |
| `--unique-stem` | No | `False` | Appends `_YYYYMMDD_HHMMSS` to `--stem` to guarantee non-colliding outputs. Mutually exclusive with `--overwrite`. |
| `--overwrite` | No | `False` | Explicitly authorizes overwriting pre-existing `<stem>.{json,md,html}` files (with transactional `.bak` rollback on error). |
| `--host` | No | `127.0.0.1` | Local Batfish host. Restricted to `127.0.0.1`, `localhost`, or `::1`. |
| `--max-traces` | No | Policy value (`256`) | Bounded ECMP trace limit per flow (`1..1024`). |
| `--reference-name` | No | Folder name | Optional descriptive label for reference snapshot in reports. |
| `--candidate-name` | No | Folder name | Optional descriptive label for candidate snapshot in reports. |
| `--network` | No | `nac_0003_cli` | Logical prefix for the ephemeral Batfish network (deleted in `finally`). |

---

## 4. Exit Codes

| Exit Code | Meaning | Typical Cause |
|---|---|---|
| **`0`** | **`PASS`** | Validation completed; global verdict is `PASS`. |
| **`2`** | **`FAIL`** | Validation completed; demonstrated policy violation in candidate (`FAIL`). |
| **`3`** | **`UNKNOWN`** | Validation completed; mandatory uncertainty (incomplete snapshot, partial ECMP coverage without counterexample, `NO_ROUTE` on `deny`, unrelated ACL masking `specific_acl`, failed differential query, or `UNKNOWN` reference baseline). |
| **`1`** | **Input / Safety Error** | Missing directory, invalid policy JSON, non-local `--host`, malicious `--stem`, or existing output files when `--overwrite` is not set (fail-fast before contacting Batfish). |
| **`4`** | **Operational Error** | Local Batfish unreachable/timeout, staging integrity check failure, or I/O error during report publication. |

---

## 5. Running the Test Suites

### Offline unit & security tests (87 tests, no Docker required)
```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

### End-to-end integration suite (12 scenarios + CLI, requires Batfish on `127.0.0.1`)
```bash
python tests/run_integration_suite.py
```

---

## 6. Troubleshooting

- **`[ERROR DE ENTRADA] Ya existen informes previos...` (exit 1):** Use a new `--stem`, add `--unique-stem`, or pass `--overwrite`.
- **`[ERROR DE ENTRADA] Host Batfish no autorizado` (exit 1):** Only `127.0.0.1`, `localhost`, and `::1` are allowed.
- **`[ERROR OPERATIVO] No se pudo conectar...` (exit 4):** Verify `docker ps` shows the Batfish container listening on `127.0.0.1:9996-9997`.
- **Stale `.nac.lock` after abrupt crash (`SIGKILL` / power loss):** The tool fails closed to prevent silent corruption and prints the exact `.<stem>.nac.lock` path. Confirm the PID recorded inside the lock file is no longer running, remove the lock file, and re-run.
