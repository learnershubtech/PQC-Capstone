# PKI Architecture and Migration Approach (Phase 5)

> Synthetic banking PKI (`data/sample_pki.json`). Assessment rules and the planning horizon are
> **project-defined**, not NIST or regulatory requirements. This document is a *conceptual*
> approach, not a validated migration plan.

## 1. What the platform models
| Concept | Model | Purpose |
|---|---|---|
| Root / Intermediate / Issuing CA | `PkiComponent` (parent link) | Trust hierarchy, key storage (HSM/software), offline root, CRL/OCSP availability, CA validity |
| Certificate profile (template) | `CertificateProfile` | What an issuing CA offers: purpose, algorithms, validity, auto-enrolment |
| Certificate | `Certificate` (metadata only) | Lifecycle (expiry, revocation) and **link to the inventory asset that depends on it** |
| Trust relationship | `TrustRelationship` | Which trust stores / client populations trust a CA and how it is distributed |
| PQC readiness | `PqcReadinessRecord` (append-only) | Evidence per CA across six separate dimensions |

No certificate bodies or private keys are stored. All writes are audited (Phase 4).

## 2. Six dimensions - why "PQC certificate" is not "PQC PKI"
Each dimension is recorded independently and needs an evidence reference to be marked
`Supported - untested` or `Validated`:

1. **PQC-capable certificate algorithm** - the intended algorithm (for example ML-DSA, SLH-DSA)
   is available for this CA's certificates.
2. **Certificate format / profile compatibility** - the X.509 profile, OIDs and extensions for
   that algorithm are defined and accepted by the tooling in use.
3. **CA signing capability** - the CA software can actually sign with it.
4. **Client and server support** - relying parties (browsers, OS, libraries, appliances, mobile,
   mainframe) can parse and validate it.
5. **Trust-chain interoperability** - complete chains validate across all intended clients.
6. **Key storage / HSM support** - the HSM or KMS holding CA keys supports the algorithm.

Overall status is conservative: `Blocked` if any dimension is `Not supported`, `Incomplete`
while any is `Unknown` or untested, and at most "eligible for a **pilot** proposal" when all six
are validated. The platform never outputs "ready" or "quantum-safe".

Do not assume that issuing a PQC certificate automatically creates a working hybrid PKI.
Verify product, protocol and interoperability support against vendor documentation and current
standards status (for example the IETF LAMPS working group for X.509 profiles) before relying on it.

## 3. Conceptual migration approach
Rationale: signatures protect *authenticity*, so the urgent PKI risk is long-lived trust anchors
and firmware/code-signing keys that must remain trustworthy past the time a capable quantum
computer might exist; short-lived TLS leaf certificates are lower urgency than key
*establishment* (harvest-now-decrypt-later), which is handled in TLS, not by certificates.

| Stage | Activity | Exit evidence |
|---|---|---|
| 0 Discover | Inventory CAs, profiles, certificates, trust stores, HSMs; link certificates to assets | Complete hierarchy and dependency map; assessment findings triaged |
| 1 Hygiene | Fix expired/expiring certs, weak RSA, software-held CA keys, missing revocation | Findings closed with evidence |
| 2 Decide | Choose a strategy per use case (see below); confirm vendor roadmaps for CA software and HSM | Architecture decision record, human-approved |
| 3 Pilot | Stand up an isolated test hierarchy using a maintained implementation; test with representative clients | Six dimensions recorded with evidence for the pilot CA |
| 4 Interoperate | Test chains, revocation, enrolment protocols, monitoring, performance (larger keys/signatures) | Interoperability and performance reports |
| 5 Approve | Independent approval; enable production PQC through the governed setting (admin + approval reference) | Recorded approval, audit trail |
| 6 Roll out and retire | Phased by risk ranking (Phase 3) and dependency impact; plan rollback; retire classical anchors on a schedule | Per-phase evidence; legacy removal plan |

### Strategy options (alternatives considered)
| Option | Idea | Pros | Cons / risks |
|---|---|---|---|
| Parallel PQC hierarchy | A separate PQC root/issuing CAs alongside the classical ones; relying parties trust both | Clear separation, no change to existing chains, easy rollback | Two PKIs to operate; clients must support PQC validation; trust-store distribution |
| Hybrid/composite or dual-signature certificates | One certificate carries classical and PQC material, in formats defined by standards or drafts | Single issuance path; protection if one algorithm fails | Standards maturity varies by mechanism; client support uncertain; must follow a defined specification - never invent one by concatenating outputs or pairing two certificates ad hoc |
| Classical now, PQC at CA/HSM refresh | Defer until products support it | Lowest effort today | Long-lived anchors may outlive the planning horizon; dependency on vendors |

Recommendation for this prototype (a project assumption, not a universal answer): complete
discovery and hygiene first, plan a parallel hierarchy for a pilot, and treat hybrid mechanisms
as a later evaluation once client support is evidenced.

## 4. Assessment rules implemented
Findings carry severity High/Medium/Info and are prioritisation aids:

| Rule | Severity |
|---|---|
| Certificate or CA expired / expiring within 30 days | High |
| Certificate expiring within 90 days | Medium |
| RSA below 2048 bits | High |
| Root CA key not in HSM | High |
| Certificate/CA validity extends beyond its issuer | High |
| Root CA not offline; CA key in software/unknown storage; no CRL or OCSP | Medium |
| Revoked certificate still linked to an asset; active certificate from a retired CA | Medium |
| Classical-only CA valid beyond the project planning horizon (2035, project assumption) | Medium |
| Any quantum-vulnerable public-key algorithm (RSA, EC, DH, EdDSA) | Info |

Dependency impact per CA: certificates issued, descendant CAs, and the set of inventory assets
that depend on it (directly or through descendants) - the blast radius of a CA change.

## 5. Security considerations and limitations
- Metadata is entered by analysts (or a future importer); the platform does **not** connect to a
  CA, scan networks or parse certificates, so data quality depends on the source.
- Evidence references and the dimension statuses are asserted by people and not verified.
- Role model is coarse (viewer/analyst/admin); no per-CA authorisation yet.
- Revocation freshness, OCSP stapling, CT logging, name constraints and path-length constraints
  are not modelled.
- Loading the sample: import `data/sample_assets.csv` first, then run
  `PQC_TOKEN=<analyst token> .venv/bin/python scripts/load_sample_pki.py`.
