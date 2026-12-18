# Independent PQC cross-check against NIST ACVP vectors

**Run on 2026-12-19.** Vectors: NIST `usnistgov/ACVP-Server`, folder `gen-val/json-files` (sparse checkout into a scratch
folder, not committed; the whole tree is ~825 MB, only four `ML-*` folders were used). Script: `scripts/acvp_check.py`.
Library under test: PyCA `cryptography` 51.0.1 (OpenSSL backend), the one this platform uses for ML-KEM and ML-DSA.

| Check | Result |
|---|---|
| ML-KEM-768 keyGen (seed `d‖z` -> encapsulation key) | 25/25 |
| ML-KEM-1024 keyGen | 25/25 |
| ML-DSA-44 / 65 / 87 keyGen (seed -> public key) | 25/25 each |
| ML-DSA-44 / 65 / 87 sigVer, external interface, pure (accept/reject matches NIST, including invalid cases) | 15/15 each |
| **Total** | **170/170, 0 failures** |

## What this is evidence for
The library's key generation and signature verification agree with NIST's expected answers for these cases, so the demos in
this platform (`/pqc/demo`) rest on a correct implementation for them. It is the "independent cross-check" the roadmap listed
(ACVP route; liboqs was not used).

## What it is NOT
- **Not a FIPS 140-3 / CAVP validation** of this platform, of the `cryptography` wheel, or of its OpenSSL. Vectors passing is
  not a certificate.
- **Not covered:** ML-DSA sigGen, sigVer in the internal/external-mu/pre-hash interfaces (135 vectors skipped); ML-KEM
  encapsulation and decapsulation (the library imports ML-KEM keys from a seed only and encapsulation is randomised, so NIST's
  fixed-message and full-key vectors cannot be replayed); ML-KEM-512 (not offered by the library); SLH-DSA (OpenSSL 3.5 CLI,
  not cross-checked). The prompt-defined provider comparison in `/pqc/interoperability/library-check` remains a
  self-consistency check, not a vector test.
- The vector files are fetched by the operator; this repository does not bundle them and the script is not part of CI.

Reproduce: see the header of `scripts/acvp_check.py`.
