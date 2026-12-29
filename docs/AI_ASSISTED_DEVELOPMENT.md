# AI-Assisted Development Disclosure (`v0.2.0`)

Transparency is a core engineering value of this project. **AI coding assistants were used during the development, test generation, documentation, and adversarial auditing of `Network AI Copilot` (`v0.1.0` and `v0.2.0`)**, under strict human ownership and empirical verification discipline.

---

## How AI Was Used — and How Engineering Rigor Was Enforced

1. **Human Ownership & Technical Direction:**
   - The project owner (a Telecommunications / Telematics Engineering student preparing for CCNA and network/cloud engineering roles) defined project goals and non-negotiable constraints (`0 EUR` additional budget, local-only execution, zero real production access, zero generative backends in `v0.2.0`), reviewed every architectural trade-off, manually executed network configuration labs, and verified outputs locally.
2. **AI-Assisted Implementation & Test Authoring:**
   - AI assistants helped draft modular Python code (`nac_validator` and `nac_validator/copilot/`), unit/integration/adversarial test suites, self-contained HTML reports, and technical documentation.
3. **Adversarial Verification Over Blind Trust:**
   - **No AI-generated code or claim was accepted without empirical proof.**
   - In `v0.1.0` (`NAC-MVP-M06` / `M06-R2`), independent auditing caught and drove remediation of 5 real defects (multi-file rollback, multi-process TOCTOU race, snapshot staging TOCTOU, Markdown/HTML parity).
   - In `v0.2.0` (`NAC-RD-001` → `NAC-RD-002` → `NAC-RD-003` → `NAC-RD-003-P1`), independent auditing reproduced 31/32 flaws in the initial prototype, hardened all 34 adversarial/integrity/isolation vectors, stripped all generative/HTTP backend code from the `v0.2.0` distribution, uncovered 6 real rule-based routing/abstention gaps on 24 pre-frozen unseen questions (`18/24`), and then remediated them with safe unrecognized-question abstention, mixed-scope splitting (`PARTIAL_OUT_OF_SCOPE`), and explicit unmatched-entity reporting — verified across **78/78** bilingual evaluation cases (**30/30** `RD-002`, **24/24** `RD-003`, and **24/24** new pre-frozen `RD-003-P1` cases).
4. **Zero Generative AI Inside Runtime (`v0.2.0`):**
   - Both the `nac_validator` validation engine and the new `nac_validator explain` subcommand execute **100 % deterministically** with **zero LLM/SLM calls, zero generative backends, zero GPU inference, and zero external network calls**. Every verdict (`PASS` / `FAIL` / `UNKNOWN`) and every explanation is reproducible (verified via SHA-256 integrity and consistency checks) and grounded strictly in Batfish static network modeling.
