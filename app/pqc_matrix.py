"""Interoperability analysis: separates what is VERIFIED in this environment from what is NOT.

The matrix deliberately keeps the layers apart (standard, library, protocol, product, production).
A green library result never implies that a CA, HSM, browser or load balancer supports the algorithm.
"""
from app import pqc_providers as prov
from app import pqc_registry as reg

VERIFIED, AVAILABLE, NOT_VERIFIED, NOT_AVAILABLE = ("Verified here", "Check available on demand",
                                                    "Not verified", "Not available here")


def _family_algorithms(algorithm: str) -> list[str]:
    return [a.name for a in reg.REGISTRY if a.algorithm == algorithm]


def build() -> dict:
    rows = []
    for fam, standard in (("ML-KEM", "FIPS 203"), ("ML-DSA", "FIPS 204"), ("SLH-DSA", "FIPS 205")):
        names = _family_algorithms(fam)
        supported = [n for n in names if prov.providers_for(n)]
        both = [n for n in names if len(prov.providers_for(n)) == 2]
        crypto = [n for n in names if n in prov.cryptography_algorithms()]
        tls = {"ML-KEM": (AVAILABLE, "Hybrid key-exchange groups (e.g. X25519MLKEM768) via OpenSSL loopback handshake"),
               "ML-DSA": (AVAILABLE, "ML-DSA server certificate via OpenSSL loopback handshake"),
               "SLH-DSA": (NOT_VERIFIED, "SLH-DSA in TLS 1.3 was not tested by this platform")}[fam]
        levels = [
            {"level": "1. Standards-defined", "status": VERIFIED, "detail": f"{standard} defines {len(names)} parameter sets"},
            {"level": "2. Library support (functional key generation)",
             "status": VERIFIED if supported else NOT_AVAILABLE,
             "detail": f"{len(supported)} of {len(names)} parameter sets work here: {', '.join(supported) or 'none'}"},
            {"level": "3. Library round-trip demonstration",
             "status": AVAILABLE if supported else NOT_AVAILABLE, "detail": "POST /pqc/demo"},
            {"level": "4. Cross-front-end check (same OpenSSL code base)",
             "status": AVAILABLE if both and crypto else NOT_AVAILABLE,
             "detail": "POST /pqc/interoperability/library-check" if both and crypto
             else "needs both PyCA cryptography and OpenSSL CLI support for the algorithm"},
            {"level": "5. Independent implementation cross-check (e.g. liboqs, NIST known-answer tests)",
             "status": NOT_AVAILABLE, "detail": "liboqs not installed; no known-answer vectors loaded"},
            {"level": "6. Protocol level (TLS 1.3, OpenSSL to OpenSSL)", "status": tls[0], "detail": tls[1]},
            {"level": "7. Enterprise PKI / CA software", "status": NOT_VERIFIED,
             "detail": "Needs product testing; record evidence per CA in /pki/components/{id}/pqc-readiness"},
            {"level": "8. HSM / KMS", "status": NOT_VERIFIED, "detail": "Needs vendor confirmation and testing"},
            {"level": "9. Clients, browsers, proxies, load balancers, mobile, mainframe", "status": NOT_VERIFIED,
             "detail": "Needs per-client interoperability testing"},
            {"level": "10. Production readiness (validated module, approvals)", "status": NOT_VERIFIED,
             "detail": "No claim. Requires independent validation and approval (production PQC is disabled by default)"},
        ]
        rows.append({"algorithm_family": fam, "standard": standard, "levels": levels})
    return {
        "families": rows,
        "note": ("Statuses describe what THIS platform has verified in THIS environment. 'Not verified' means "
                 "unknown, not unsupported."),
    }
