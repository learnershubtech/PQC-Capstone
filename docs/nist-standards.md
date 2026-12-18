# NIST PQC Standards and Core Concepts

> All banking examples in this repository are **synthetic**. Scoring weights, thresholds and policy
> profiles are **project-defined assumptions**, not NIST requirements.

## 1. The business problem in plain language

A bank protects customer data, payments and identities with cryptography: TLS on every API,
certificates on every server, signatures on software and documents, encryption on databases and
backups. Almost nobody can answer "where exactly do we use RSA or elliptic-curve cryptography, who
owns it, and how long must the data it protects stay secret?"

The widely used public-key algorithms (RSA, Diffie-Hellman, ECDH, ECDSA) would be broken by a
sufficiently large, fault-tolerant quantum computer running Shor's algorithm. No such machine is
known to exist today, and nobody can say with certainty when one will. But:

- **Harvest-now, decrypt-later (HNDL):** an adversary can record encrypted traffic or steal
  encrypted data today and decrypt it years later. For data that must stay confidential for 10-25
  years (mortgages, identity records, medical or legal data), the risk starts *now*.
- **Migration is slow:** inventories, certificate chains, HSMs, vendors, mainframes and regulators
  mean migration is a multi-year programme. Starting after the threat is real is too late.
- **Signatures are different:** forged signatures only matter once a quantum computer exists, but
  long-lived roots of trust and firmware signing keys must be replaced *before* then.

This platform helps an enterprise **discover, classify, assess, prioritise and govern** its move to
quantum-resistant cryptography.

## 2. Key distinctions

| Term | Definition | Banking example |
|---|---|---|
| Classical cryptography | RSA, ECC (ECDH/ECDSA), finite-field DH; AES and SHA-2/3 are *symmetric/hash* algorithms and are affected differently | TLS 1.3 with ECDHE key exchange and ECDSA certificates on a payment API |
| Post-quantum cryptography (PQC) | New algorithms believed hard for both classical and quantum computers. They run on **ordinary computers**; PQC is *not* quantum computing | ML-KEM replacing ECDHE for key establishment |
| PKI | The trust system: CAs, certificates, trust stores, revocation, lifecycle, HSM-protected keys | Root CA -> Intermediate CA -> Issuing CA -> API server certificate |
| Cryptographic agility | The ability to change algorithms, parameters and providers without redesigning systems, with governance and audit | Switching a service's key exchange via configuration, with an approved policy and rollback |

Symmetric note: Grover's algorithm gives only a quadratic speed-up, so AES-256 and SHA-384/SHA-512
remain acceptable; AES-128 is generally discussed as reduced margin rather than "broken".

## 3. The three NIST standards (finalised 13 August 2024)

| Standard | Algorithm (original name) | Type | Purpose |
|---|---|---|---|
| FIPS 203 | ML-KEM (CRYSTALS-Kyber) | Key-encapsulation mechanism | Establish a shared secret over an untrusted channel |
| FIPS 204 | ML-DSA (CRYSTALS-Dilithium) | Lattice-based signature | General-purpose digital signatures |
| FIPS 205 | SLH-DSA (SPHINCS+) | Stateless hash-based signature | Signatures with conservative, hash-only security assumptions |

### ML-KEM (FIPS 203)
- **Is** a KEM: one party encapsulates a secret to a public key; the other decapsulates. It
  replaces ECDH/DH-style *key establishment*. **It is not a signature algorithm.**
- Parameter sets: ML-KEM-512, ML-KEM-768, ML-KEM-1024. This project's pilot profiles use 768.
- Architecture impact: TLS handshakes, VPNs, message encryption key setup. Larger keys and
  ciphertexts than ECDH affect handshake size, MTU and middleboxes.

### ML-DSA (FIPS 204)
- Signatures for certificates, code signing, document signing, authentication.
- Parameter sets: ML-DSA-44, ML-DSA-65, ML-DSA-87. Pilot profile uses 65.
- Architecture impact: certificate and signature sizes grow substantially; CA software, HSMs,
  certificate profiles and client validation libraries must all support it.

### SLH-DSA (FIPS 205)
- Hash-based signatures; security relies only on hash-function properties, giving **algorithm
  diversity** versus lattice-based schemes. Trade-off: larger signatures and slower signing.
- Twelve parameter sets (SHA2/SHAKE, 128/192/256, "s" small / "f" fast).
- Suited to long-lived roots, firmware and high-assurance signing where size/speed matter less.

### Other points to keep accurate
- NIST selected **HQC** (March 2025) as a backup KEM; a draft standard was expected afterwards.
  Verify current status in primary NIST publications before relying on it.
- NIST IR 8547 (initial public draft) proposes a transition timeline for deprecating and
  disallowing quantum-vulnerable algorithms. It is a **draft**; confirm its current status.
- A **hybrid** deployment (classical + PQC) must be defined by a protocol specification (for
  example hybrid key exchange in TLS). It is **not** achieved by "using two certificates" or
  concatenating outputs ad hoc. This project never fakes a hybrid protocol.
- Do not assume any TLS stack, PKI product, HSM or cloud service supports every PQC algorithm.
  Verify against vendor documentation and test interoperability.

## 4. Where each standard fits in the enterprise

| Layer | Today | PQC direction |
|---|---|---|
| Transport (TLS, VPN, IPsec) | ECDHE key exchange | ML-KEM (typically hybrid first) |
| Server/client certificates | RSA/ECDSA | ML-DSA / SLH-DSA, subject to CA and client support |
| Code and firmware signing | RSA/ECDSA | ML-DSA, SLH-DSA (long-lived keys first) |
| Data at rest | AES-256 with wrapped keys | Key wrapping/distribution via ML-KEM where applicable |
| Identity/tokens (JWT, SAML, OIDC) | RSA/ECDSA signatures | PQC signatures as ecosystem support matures |

## 5. Evidence levels used in this project

1. **Standards-defined** - the algorithm exists in a FIPS.
2. **Library support** - a maintained library implements it (for example liboqs; verify version).
3. **Protocol interoperability** - the protocol/stack negotiates and validates it end to end.
4. **Demonstration/simulation** - illustrative only; never evidence of real security.
5. **Production readiness** - independently validated and approved (for example FIPS 140-3
   validated modules where required).

An inventory entry that *names* a PQC algorithm is **not** evidence that the asset is
quantum-safe. Actual configuration and interoperable implementation must be evidenced.
