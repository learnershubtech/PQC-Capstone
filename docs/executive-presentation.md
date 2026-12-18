# Executive Presentation (Deliverable 20)

> Slide outline with speaker notes for an Enterprise Architecture / CISO panel (about 12 slides, 15-20 minutes).
> All figures come from synthetic data; say so on the first slide. Convert to slides with any tool; the structure is
> deliberately plain.

---
### 1. Title and framing
**Enterprise Quantum Readiness and Cryptographic Agility Platform** - a decision-support prototype.
*Synthetic data. Not a compliance tool. Project-defined scoring.*
- Notes: set expectations: this plans and evidences; it does not change systems or certify anything.

### 2. The problem in banking terms
- Today's public-key cryptography (TLS key exchange, certificates, signatures) could be broken by a sufficiently large quantum computer.
- **Harvest now, decrypt later:** data captured today under quantum-vulnerable key exchange may be readable later. Long-lived, sensitive data is the exposure.
- The real enterprise problem is *knowing where, who depends, what first, and proving each step*.

### 3. What NIST has standardised
ML-KEM (FIPS 203, key establishment), ML-DSA (FIPS 204, signatures), SLH-DSA (FIPS 205, hash-based signatures); August 2024.
- Notes: other items (transition timeline draft, backup KEM, additional signature) must be checked against primary NIST sources; this project does not rely on them.

### 4. Approach: evidence-first, human-governed
Inventory -> risk -> dependencies -> policy -> pilot evidence -> approval -> audit. Principles: fail closed, no readiness without evidence, AI advises and humans decide.

### 5. Architecture at a glance
Context + logical diagrams from `docs/enterprise-architecture.md`. Keycloak identity, FastAPI services, SQLite (target PostgreSQL), hash-chained audit, optional LLM (off by default).

### 6. Demonstration: where to start (Scenarios A and B)
Ranked risk with transparent arithmetic: Payment API 92.25 and Customer Database 86.50 (Critical). Harvest-now-decrypt-later screen flags both (plus a digital banking app in the extended data set).
- Notes: weights are project-defined; show the explanation text.

### 7. Demonstration: dependencies and PKI (Scenarios C and D)
Blast radius of a CA change; legacy CA findings; readiness recorded per dimension and never rolled up to "ready".

### 8. Demonstration: PQC on maintained software
ML-KEM / ML-DSA / SLH-DSA demonstrations; loopback TLS 1.3 handshake with the hybrid group `X25519MLKEM768` and an ML-DSA-65 certificate.
- Notes: library-level evidence only: no FIPS-validated module claim, no peer interoperability, benchmarks indicative.

### 9. Demonstration: AI under control (Scenario E)
Facts with sources -> retrieval from approved documents -> guardrails -> pending recommendation -> a different person approves -> audit.
Show the injection attempt being quarantined and the self-approval being refused.

### 10. Roadmap
Waves 0-3 from `docs/migration-roadmap.md`: evidence, pilot, pre-production validation, separately approved production change. No dates or costs are estimated.

### 11. Security and DevSecOps posture
Threat model (24 threats), control matrix (26 controls: 1 not implemented, several partial with stated gaps), lint/SAST/dependency/coverage gates, hardened container, image scan, SBOM.
- Notes: be explicit that the GitHub workflows have not run, and about the unfixed base-image findings.

### 12. Limits and next steps
- Audit protection depends on exported signed checkpoints; encryption at rest covers five columns only; manual data entry; dependency edges are entered by people; AI quality unmeasured; no live bank data.
- Next: PostgreSQL and whole-database encryption, discovery connectors, live dashboard. (Independent ACVP cross-check done: docs/pqc-crosscheck.md.)
- Ask of the panel: which asset class should be piloted first, and who owns CA readiness evidence?

---
## Likely panel questions
| Question | Answer |
|---|---|
| Why not just turn on PQC? | Protocol, HSM, PKI and client support differ per product and must be evidenced; a PQC certificate alone does not give a working hybrid PKI. |
| How do you stop the AI being manipulated? | Approval-gated knowledge, quarantine, untrusted framing, independent output validation and a human decision; heuristics alone are not relied on. |
| What would you do first on Monday? | Wave 0 for the top-ranked assets: attach configuration evidence, link certificate dependencies, record CA readiness. |
| What is NOT proven? | Real-world interoperability, FIPS validation, AI answer quality, live-IdP behaviour for later phases, CI on the hosted pipeline. |
| What are the main architecture trade-offs? | Transparency over sophistication in scoring, SQLite over PostgreSQL for now, offline AI by default, static dashboard over Streamlit. |
