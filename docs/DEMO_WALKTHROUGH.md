# 5-Minute Technical Demo Walkthrough (For Reviewers & Network Engineers)

This walkthrough demonstrates how `nac_validator` catches real network engineering failure modes that conventional diffs and single-path pings miss. You can follow **Part 1** with zero setup (opening the pre-generated offline HTML reports in any browser) and optionally run **Part 2** live against local Batfish.

---

## Part 1 — Offline HTML Report Inspection (Zero Setup, ~3 Minutes)

Open the three pre-generated reports in `demos/` directly in your browser (100 % offline, zero external scripts):

### 1. Partial ECMP Failure (`FAIL`) — [`demos/demo_02_scenario11_ecmp_fail.html`](../demos/demo_02_scenario11_ecmp_fail.html)
- **What changed:** Someone attached a new inbound ACL (`ACL_CORE_B_BLOCK_HTTP`) on `core-b[GigabitEthernet0/0]` blocking `TCP/80`, leaving `core-a` untouched.
- **Why naive tools miss it:** Look at `B2_HTTP_ALLOW` → `differentialReachability` returned **`0` rows** (because `host-branch` is still reachable via `core-a`!), and `compareFilters` scoped to `gw-branch` returned `0` rows (and is honestly flagged **`INCOMPLETE`**).
- **What `nac_validator` catches:**
  - Global banner: **`FAIL` (`FAIL_NEW_REGRESSION`)**.
  - Interactive Policy Table: click the **`FAIL`** filter pill → isolates `B2_HTTP_ALLOW` (`2/2` ECMP coverage, dispositions `ACCEPTED` + `DENIED_IN`).
  - Expanded ECMP trace view: Path #1 (`host-hq → gw-hq → core-a → gw-branch → host-branch`) is `ACCEPTED`, while Path #2 (`host-hq → gw-hq → core-b`) terminates in **`DENIED_IN`** with structured attribution **`core-b[GigabitEthernet0/0] / ACL_CORE_B_BLOCK_HTTP (in)`**.
  - Differential section: **Interface ACL Attachment Changes** (`Incoming_Filter_Name`) pinpoints `core-b[GigabitEthernet0/0] (in): — → ACL_CORE_B_BLOCK_HTTP`.

### 2. Indeterminate Baseline (`UNKNOWN`) — [`demos/demo_03_r5_ref_unknown.html`](../demos/demo_03_r5_ref_unknown.html)
- **What happened:** The candidate restores OSPF routing (`ref_ecmp_ok`) and passes **3/3** policies (`candidate_compliance_status = PASS`). However, in the reference snapshot (`cand_routing_break`), `gw-hq` had **no OSPF route** to the branch (`NO_ROUTE`), making `B3_RDP_DENY` **`UNKNOWN`** in reference (a broken route is *not* proof that the ACL blocked RDP!).
- **What `nac_validator` proves:**
  - Global verdict refuses to emit `PASS` and returns **`UNKNOWN` (`UNKNOWN_REFERENCE_POLICY_INDETERMINATE`)**, while clearly distinguishing **Candidate Absolute Compliance: `PASS (3/0/0)`** and **Remediated policies: `B1_SSH_ALLOW`, `B2_HTTP_ALLOW`** alongside **Indeterminate: `B3_RDP_DENY`**.
  - Section 4 shows exact RIB diffs (`58 → 62`, `+4` routes restored).

### 3. Verified Remediation with Specific ACL Attribution (`PASS`) — [`demos/demo_01_lab01_pass.html`](../demos/demo_01_lab01_pass.html)
- **What changed:** Migrated an outbound branch ACL from HTTP (`TCP/80`) to HTTPS (`TCP/443`) while requiring `L3_HTTP_DENY` and `L4_RDP_DENY` to be blocked **specifically** by `gw-branch[GigabitEthernet0/2] / ACL_BRANCH_OUT (out)`.
- **What `nac_validator` proves:**
  - Global verdict: **`PASS` (`PASS_REMEDIATED`)**, Reference `FAIL (2/2/0)` → Candidate `PASS (4/0/0)`, `2/2` ECMP paths verified on all 4 policies, exact `compareFilters` rule delta (`eq 80 → deny ip any any`, `eq 443 → permit`), and SHA-256 input/output fingerprints in Section 6.

---

## Part 2 — Live CLI Demonstration (~2 Minutes, Local Batfish Required)

### 1. Trigger a 3-way ECMP partial regression on the 5-router OSPF Area 10 fabric
```bash
python -m nac_validator \
  --reference topologies/campus_dc_fabric/snap_baseline_ok \
  --candidate topologies/campus_dc_fabric/snap_ecmp_partial_gamma_block \
  --policy policies/campus_dc_policy.json \
  --out-dir ./demo_out \
  --stem campus_ecmp_fail \
  --unique-stem
```
Check the exit code (`echo $?` on Linux/macOS or `echo $LASTEXITCODE` on PowerShell) → **`2` (`FAIL`)**, with 1 of 3 ECMP paths dropped on `spine-gamma[FastEthernet0/0] / ACL_SPINE_GAMMA_IN (in)`.

### 2. Trigger a Specific-ACL masking scenario (`UNKNOWN`)
```bash
python -m nac_validator \
  --reference topologies/campus_dc_fabric/snap_baseline_ok \
  --candidate topologies/campus_dc_fabric/snap_wrong_acl_on_spines \
  --policy policies/campus_dc_policy.json \
  --out-dir ./demo_out \
  --stem campus_wrong_acl \
  --unique-stem
```
Check the exit code → **`3` (`UNKNOWN`)**: even though PostgreSQL (`TCP/5432`) is dropped `3/3` times by `ACL_TRANSIT_DENY_DB` on the spines, `nac_validator` refuses to emit `PASS` because `ACL_DC_EGRESS` on `edge-dc` was never reached (and is actually misconfigured open!).

### 3. Demonstrate fail-fast CLI security guards (no Batfish call)
```bash
# Blocked path traversal -> exit code 1
python -m nac_validator --reference topologies/branch_ecmp/ref_ecmp_ok --candidate topologies/branch_ecmp/ref_ecmp_ok --policy policies/branch_ecmp_policy.json --out-dir ./demo_out --stem "../escape"

# Blocked non-local Batfish host -> exit code 1
python -m nac_validator --reference topologies/branch_ecmp/ref_ecmp_ok --candidate topologies/branch_ecmp/ref_ecmp_ok --policy policies/branch_ecmp_policy.json --out-dir ./demo_out --host 192.168.1.50
```
