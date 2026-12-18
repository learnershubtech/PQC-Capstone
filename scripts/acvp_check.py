"""Cross-check the PQC library against NIST ACVP-Server test vectors (independent of this project's own demos).

Vectors are NOT bundled. Fetch them yourself (they are large: the whole json-files tree is ~825 MB; only four ML-* folders are used):
    git clone --depth 1 --filter=blob:none --sparse https://github.com/usnistgov/ACVP-Server.git acvp
    git -C acvp sparse-checkout set gen-val/json-files
Run:  python scripts/acvp_check.py acvp/gen-val/json-files

What is covered (and what is not) is printed at the end. Passing vectors is evidence about the LIBRARY'S correctness for
those cases; it is not a FIPS validation of this platform, of the library build, or of the OpenSSL provider.
"""
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

KEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}
DSA = {"ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
       "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
       "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey)}
tally: dict[str, list[int]] = {}
skipped: dict[str, int] = {}


def record(name: str, ok: bool) -> None:
    t = tally.setdefault(name, [0, 0])
    t[0 if ok else 1] += 1


def load(root: Path, folder: str) -> dict:
    return json.loads((root / folder / "internalProjection.json").read_text())


def hx(s: str) -> bytes:
    return bytes.fromhex(s)


def kem_keygen(root: Path) -> None:
    for g in load(root, "ML-KEM-keyGen-FIPS203")["testGroups"]:
        cls = KEM.get(g["parameterSet"])
        if cls is None:
            skipped[f"ML-KEM keyGen {g['parameterSet']} (not offered by the library)"] = len(g["tests"])
            continue
        for t in g["tests"]:
            key = cls.from_seed_bytes(hx(t["d"]) + hx(t["z"]))  # FIPS 203 seed = d || z
            record(f"{g['parameterSet']} keyGen: encapsulation key", key.public_key().public_bytes_raw() == hx(t["ek"]))


def dsa_keygen(root: Path) -> None:
    for g in load(root, "ML-DSA-keyGen-FIPS204")["testGroups"]:
        priv, _ = DSA[g["parameterSet"]]
        for t in g["tests"]:
            key = priv.from_seed_bytes(hx(t["seed"]))
            record(f"{g['parameterSet']} keyGen: public key", key.public_key().public_bytes_raw() == hx(t["pk"]))


def dsa_sigver(root: Path) -> None:
    for g in load(root, "ML-DSA-sigVer-FIPS204")["testGroups"]:
        if not (g["signatureInterface"] == "external" and g["preHash"] == "pure"):
            skipped[f"ML-DSA sigVer {g['parameterSet']} {g['signatureInterface']}/{g['preHash']}/externalMu={g['externalMu']}"] = len(g["tests"])
            continue
        _, pub = DSA[g["parameterSet"]]
        for t in g["tests"]:
            try:
                pub.from_public_bytes(hx(t["pk"])).verify(hx(t["signature"]), hx(t["message"]), hx(t["context"]))
                accepted = True
            except (InvalidSignature, ValueError):
                accepted = False
            record(f"{g['parameterSet']} sigVer (external, pure): accept/reject matches NIST", accepted == t["testPassed"])


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    root = Path(sys.argv[1])
    kem_keygen(root)
    dsa_keygen(root)
    dsa_sigver(root)
    bad = 0
    for name, (ok, fail) in sorted(tally.items()):
        print(f"{'PASS' if not fail else 'FAIL'}  {name}: {ok}/{ok + fail}")
        bad += fail
    print(f"\nTotal vectors checked: {sum(a + b for a, b in tally.values())}; failures: {bad}")
    print("NOT covered (library limits or out of scope):")
    for k, v in sorted(skipped.items()):
        print(f"  - {k}: {v} vectors")
    print("  - ML-KEM encapsulation/decapsulation vectors: the library imports ML-KEM keys from a seed only, "
          "and encapsulation is randomised, so NIST's fixed-message and full-key vectors cannot be replayed")
    print("  - ML-DSA sigGen, SLH-DSA (OpenSSL CLI, not tested here), ML-KEM-512")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
