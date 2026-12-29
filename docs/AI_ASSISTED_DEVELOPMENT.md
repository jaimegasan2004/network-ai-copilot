# AI-Assisted Development Disclosure

Transparency is a core engineering value of this project. **AI coding assistants were used during the development, test generation, documentation, and adversarial auditing of `Network AI Copilot` (`v0.1.0`)**, under strict human ownership and verification discipline.

---

## How AI Was Used — and How Engineering Rigor Was Enforced

1. **Human Ownership & Technical Direction:**
   - The project owner (a Telecommunications / Telematics Engineering student preparing for CCNA and network/cloud engineering roles) defined project goals, constraints (local-only execution, $0 budget, zero real production access), reviewed every architectural trade-off, manually executed network configuration labs (e.g., Cisco IOS ACL migration on ECMP topologies), and validated outputs locally.
2. **AI-Assisted Implementation & Test Authoring:**
   - AI assistants helped draft modular Python code (`nac_validator`), unit/integration tests, self-contained HTML/CSS/JS report rendering, and structured documentation.
3. **Adversarial Verification Over Blind Trust:**
   - **No AI-generated code or claim was accepted without empirical proof.** During independent auditing of the MVP, adversarial tests deliberately attacked the codebase and uncovered real defects — including a multi-file partial `os.replace` mixture flaw, a 12/12 multi-process concurrency TOCTOU race under `overwrite=False`, a snapshot fingerprinting TOCTOU window, and Markdown/HTML parity gaps.
   - All five defects were reproduced with deterministic scripts, remediated at the root cause, and independently re-audited (including 4-way concurrency stress tests, abrupt `SIGKILL`/`TerminateProcess` crash tests, and real Chromium XSS execution tests) before approving `v0.1.0`.
4. **Zero AI Inside the Runtime Validator (`v0.1.0`):**
   - Although the long-term project vision is an AI-assisted network engineering copilot, **`v0.1.0` intentionally contains zero LLM or generative AI calls in its validation engine**. Every verdict (`PASS` / `FAIL` / `UNKNOWN`) is 100 % deterministic, reproducible (verified via SHA-256), and grounded exclusively in Batfish static network modeling.
