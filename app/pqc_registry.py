"""PQC algorithm registry: the standards-defined facts about each NIST PQC parameter set.

This is reference DATA, not an approval list. Being in the registry says nothing about whether an
algorithm is enabled, supported by a product, or approved by the enterprise - that is decided by
policy profiles (policies/crypto-profiles.json) and by recorded evidence.

Sizes are the encoded sizes defined in FIPS 203/204/205 (public key, ciphertext or signature).
tests/test_pqc.py checks them against real library output so a typo here is caught.
"""
from dataclasses import dataclass

from app import policy_engine


@dataclass(frozen=True)
class AlgorithmInfo:
    name: str
    family: str  # "KEM" | "Signature"
    standard: str  # "FIPS 203" | "FIPS 204" | "FIPS 205"
    algorithm: str  # "ML-KEM" | "ML-DSA" | "SLH-DSA"
    parameter_set: str
    nist_security_category: int  # claimed NIST category (1, 2, 3 or 5)
    public_key_bytes: int
    output_bytes: int  # ciphertext (KEM) or signature (Signature)
    shared_secret_bytes: int | None = None
    purpose: str = ""


def _kem(param, cat, pk, ct):
    return AlgorithmInfo(f"ML-KEM-{param}", "KEM", "FIPS 203", "ML-KEM", str(param), cat, pk, ct, 32,
                         "Establish a shared secret via key encapsulation (not a signature scheme)")


def _dsa(param, cat, pk, sig):
    return AlgorithmInfo(f"ML-DSA-{param}", "Signature", "FIPS 204", "ML-DSA", str(param), cat, pk, sig, None,
                         "General-purpose lattice-based digital signature")


def _slh(hash_family, level, speed, pk, sig):
    cat = {128: 1, 192: 3, 256: 5}[level]
    return AlgorithmInfo(f"SLH-DSA-{hash_family}-{level}{speed}", "Signature", "FIPS 205", "SLH-DSA",
                         f"{hash_family}-{level}{speed}", cat, pk, sig, None,
                         "Stateless hash-based signature (conservative assumptions, large signatures)")


_SLH_SIZES = {("128", "s"): (32, 7856), ("128", "f"): (32, 17088), ("192", "s"): (48, 16224),
              ("192", "f"): (48, 35664), ("256", "s"): (64, 29792), ("256", "f"): (64, 49856)}

REGISTRY: tuple[AlgorithmInfo, ...] = (
    _kem(512, 1, 800, 768), _kem(768, 3, 1184, 1088), _kem(1024, 5, 1568, 1568),
    _dsa(44, 2, 1312, 2420), _dsa(65, 3, 1952, 3309), _dsa(87, 5, 2592, 4627),
    *[
        _slh(h, int(lvl), speed, pk, sig)
        for h in ("SHA2", "SHAKE")
        for (lvl, speed), (pk, sig) in _SLH_SIZES.items()
    ],
)
BY_NAME = {a.name: a for a in REGISTRY}


def get(name: str) -> AlgorithmInfo | None:
    return BY_NAME.get(name)


def profiles_allowing(name: str, profiles: dict | None = None) -> list[str]:
    """Which policy profiles permit this algorithm (informational; production still denied by default)."""
    profiles = profiles if profiles is not None else policy_engine.load_profiles()
    key = "key_establishment" if BY_NAME[name].family == "KEM" else "signature"
    return sorted(pid for pid, p in profiles.items() if policy_engine.matches(name, p[key]))
