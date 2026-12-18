# PQC Integration (Phase 6)

> Everything here is a **demonstration with maintained implementations**. It is not evidence of
> production security, product support, FIPS 140-3 validation or interoperability beyond what is
> stated for each level below. No cryptographic primitive is implemented in this repository.

## 1. Provider evaluation (performed on the build machine, 2026-12-18)
| Provider | Version seen | Decision | Notes |
|---|---|---|---|
| PyCA `cryptography` | 51.0.1 (OpenSSL 4.1.1 backend) | **Used** | ML-KEM-768/1024, ML-DSA-44/65/87. No SLH-DSA, no ML-KEM-512. Recent PQC support: pin the version. |
| OpenSSL CLI | 4.1.0 | **Used** (subprocess) | All 18 registry parameter sets passed a functional probe. Fixed argv, no shell, private temp dir, timeout; location pinnable with `PQC_OPENSSL_BIN`. Needs OpenSSL 3.5+ on other hosts. |
| Open Quantum Safe `liboqs` / `liboqs-python` | 0.17.0 on PyPI; **not installed** | **Evaluated, not used** | Needs a native liboqs build (cmake, not present) and the wrapper may download and build it - treat as a supply-chain decision. Project documentation is research/prototyping oriented: read its current README before adopting. It is the recommended **independent** implementation for the next cross-check. |

Support is established by functional probes at runtime (`GET /pqc/providers`), never assumed.

## 2. Algorithm registry (`GET /pqc/registry`)
18 FIPS parameter sets (3 ML-KEM, 3 ML-DSA, 12 SLH-DSA) with standard, parameter set, claimed NIST
security category, public-key size, ciphertext/signature size, verified providers, and which policy
profiles permit it. Presence in the registry is **not** approval. Every FIPS size in the registry is
asserted in the tests against real library output.

| Algorithm | Public key | Ciphertext / signature | Classical comparison (measured) |
|---|---:|---:|---|
| ML-KEM-768 | 1,184 B | 1,088 B ciphertext | X25519 public key 32 B |
| ML-DSA-65 | 1,952 B | 3,309 B signature | ECDSA-P256 public key 65 B, signature ~71 B; RSA-2048 signature 256 B |
| SLH-DSA-SHA2-128f | 32 B | 17,088 B signature | (small keys, very large signatures; "s" variants trade signing time for ~7.9 KB) |

Architecture impact: handshake and certificate sizes grow (an ML-DSA-65 self-signed test certificate
was ~7.4 KB PEM versus ~0.46 KB for ECDSA-P256), which affects MTU/fragmentation, middleboxes, logs
and storage.

## 3. What each endpoint proves
| Endpoint | Evidence level | What it does NOT prove |
|---|---|---|
| `POST /pqc/demo` | Library-level demonstration: key generation, encapsulate/decapsulate or sign/verify round trip, tamper rejection, FIPS size check | Anything about protocols, products or production |
| `POST /pqc/interoperability/library-check` | PyCA cryptography <-> OpenSSL CLI exchange keys/ciphertexts/signatures (ML-KEM-768, ML-DSA-65 both directions) | Independence: **both sit on the same OpenSSL code base** |
| `POST /pqc/interoperability/tls-check` | One real TLS 1.3 handshake, OpenSSL client to OpenSSL server on loopback, with a chosen key-exchange group and server-certificate algorithm (e.g. `X25519MLKEM768` + ML-DSA-65 certificate) | Browsers, load balancers, middleboxes, HSMs, CAs, or SLH-DSA in TLS |
| `POST /pqc/benchmark` | Indicative micro-benchmarks | Capacity planning, product comparison |
| `GET /pqc/interoperability` | Ten-level matrix separating verified from not verified | "Not verified" means unknown, not unsupported |

The hybrid key exchange used in the TLS check is OpenSSL's standard hybrid group, defined by a
protocol specification. This repository does **not** build hybrids by combining certificates or
concatenating outputs.

### Measured here (2026-12-18, one Apple-silicon Mac, Python 3.14.7; median of 10 runs)
| Operation | ML-KEM-768 | ML-DSA-65 | SLH-DSA-SHA2-128f (CLI) |
|---|---:|---:|---:|
| Key generation | 0.037 ms | 0.058 ms | 11.2 ms* |
| Encapsulate / Sign | 0.009 ms | 0.111 ms | 6.8 ms* |
| Decapsulate / Verify | 0.013 ms | 0.044 ms | 3.7 ms* |

\* includes OpenSSL process start-up (median of 5 runs) - **not** primitive speed. Classical
baselines in the same run: ECDSA-P256 sign 0.012 ms / verify 0.033 ms; RSA-2048 keygen 12.7 ms.
These are single-thread, single-machine indicative numbers; they say PQC lattice schemes are fast
in CPU terms, and that size, not CPU, is the main architectural cost.

## 4. Security design of the demonstration code
- Subprocess calls: argv lists, algorithm names from a fixed registry/allow-list, no shell,
  `OPENSSL_CONF` disabled, private (0700) temporary directory removed afterwards, timeouts.
- Ephemeral keys only; key material and shared secrets are never returned, logged or audited
  (audit records algorithm, provider and pass/fail).
- Demo/benchmark/handshake endpoints need the analyst role, run one at a time (429 if busy) and
  are audited. Iterations are clamped (50 in-process, 5 for subprocess-based providers).
- The TLS check listens only on `127.0.0.1` on an ephemeral port, accepts one connection and uses
  a throwaway self-signed certificate.

## 5. Limitations and next steps
- No independent implementation (liboqs) and no NIST ACVP known-answer tests yet: add both for
  stronger correctness evidence.
- OpenSSL FIPS provider / validated-module status is not assessed.
- Requires an `openssl` executable with PQC support for SLH-DSA and ML-KEM-512 (the Docker image in
  Phase 8 must supply one).
- Side-channel resistance and secure key storage are out of scope for these demonstrations.
- Real enterprise interoperability (CA software, HSMs, clients) must be tested per product and
  recorded as evidence against the PKI components (Phase 5).
