"""Discovery of the PQC implementations actually available in THIS environment.

Nothing here is assumed: every algorithm is reported as supported only after a functional probe
(generate a key) succeeds. Two providers are used; a third was evaluated and deliberately not used:

  cryptography  PyCA library (OpenSSL-backed): ML-KEM-768/1024, ML-DSA-44/65/87 (no SLH-DSA, no ML-KEM-512).
  openssl-cli   The `openssl` executable (3.5+ for PQC): all registry algorithms if the build supports them.
  liboqs        Open Quantum Safe. Evaluated, NOT installed: needs a native liboqs build (cmake), and
                the Python wrapper may try to download/build it - a supply-chain decision for the
                enterprise to make explicitly.

SECURITY: OpenSSL is run with a fixed argv list (never a shell), algorithm names come from the
registry allow-list, keys live only in a private temporary directory that is deleted afterwards,
and every call has a timeout. Binary location can be pinned with PQC_OPENSSL_BIN.
"""
import importlib.metadata
import importlib.util
import os
import shutil
import subprocess  # nosec B404
import tempfile
from functools import lru_cache

from app import pqc_registry

OPENSSL_TIMEOUT_S = 60


class ProviderError(Exception):
    pass


# ---------------------------- cryptography provider ----------------------------
def _crypto_classes() -> dict:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

    return {
        "ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey,
        "ML-DSA-44": mldsa.MLDSA44PrivateKey, "ML-DSA-65": mldsa.MLDSA65PrivateKey,
        "ML-DSA-87": mldsa.MLDSA87PrivateKey,
    }


@lru_cache
def cryptography_algorithms() -> dict:
    """name -> private key class, only for algorithms whose key generation really works here."""
    try:
        classes = _crypto_classes()
    except Exception:  # noqa: BLE001 - older cryptography without PQC modules
        return {}
    working = {}
    for name, cls in classes.items():
        try:
            cls.generate()
            working[name] = cls
        except Exception:  # noqa: BLE001  # nosec B112
            continue
    return working


# ---------------------------- OpenSSL CLI provider ----------------------------
@lru_cache
def openssl_bin() -> str | None:
    return os.environ.get("PQC_OPENSSL_BIN") or shutil.which("openssl")


def run_openssl(args: list[str], *, cwd: str, timeout: int = OPENSSL_TIMEOUT_S, check: bool = True,
                stdin: int | None = subprocess.DEVNULL) -> subprocess.CompletedProcess:
    binary = openssl_bin()
    if not binary:
        raise ProviderError("openssl executable not found")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": cwd, "OPENSSL_CONF": os.devnull}
    try:
        # nosec B603
        proc = subprocess.run([binary, *args], cwd=cwd, env=env, capture_output=True,  # nosec B603
                              text=True, timeout=timeout, stdin=stdin, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ProviderError(f"openssl {args[0]} timed out") from exc
    if check and proc.returncode != 0:
        raise ProviderError(f"openssl {args[0]} failed: {proc.stderr.strip()[:200]}")
    return proc


@lru_cache
def openssl_version() -> str | None:
    if not openssl_bin():
        return None
    with tempfile.TemporaryDirectory() as tmp:
        try:
            return run_openssl(["version"], cwd=tmp).stdout.strip()
        except ProviderError:
            return None


@lru_cache
def openssl_algorithms() -> frozenset[str]:
    """Registry algorithms for which `openssl genpkey` really succeeds."""
    if not openssl_bin():
        return frozenset()
    ok = set()
    with tempfile.TemporaryDirectory() as tmp:
        for info in pqc_registry.REGISTRY:
            try:
                run_openssl(["genpkey", "-algorithm", info.name, "-out", "probe.pem"], cwd=tmp)
                ok.add(info.name)
            except ProviderError:
                continue
    return frozenset(ok)


def der_spki_raw_key_length(der: bytes) -> int:
    """Length of the raw public key inside a SubjectPublicKeyInfo DER blob (minimal DER reader)."""

    def read(buf: bytes, i: int):
        tag, first = buf[i], buf[i + 1]
        if first < 0x80:
            return tag, first, i + 2
        n = first & 0x7F
        return tag, int.from_bytes(buf[i + 2:i + 2 + n], "big"), i + 2 + n

    tag, _, i = read(der, 0)
    if tag != 0x30:
        raise ValueError("not a SubjectPublicKeyInfo")
    tag, length, i = read(der, i)  # AlgorithmIdentifier
    i += length
    tag, length, i = read(der, i)  # BIT STRING
    if tag != 0x03:
        raise ValueError("expected BIT STRING")
    return length - 1  # first content byte is the unused-bits count


# ---------------------------- reporting ----------------------------
def provider_report() -> list[dict]:
    try:
        crypto_version = importlib.metadata.version("cryptography")
    except importlib.metadata.PackageNotFoundError:
        crypto_version = None
    backend = None
    if crypto_version:
        try:
            from cryptography.hazmat.backends.openssl import backend as b
            backend = b.openssl_version_text()
        except Exception:  # noqa: BLE001
            backend = None
    liboqs_installed = importlib.util.find_spec("oqs") is not None
    return [
        {
            "id": "cryptography", "name": "PyCA cryptography", "version": crypto_version,
            "backend": backend, "used": True,
            "verified_algorithms": sorted(cryptography_algorithms()),
            "notes": ["Maintained, widely used Python library; PQC support is recent - pin versions.",
                      "No SLH-DSA and no ML-KEM-512 in this library version.",
                      "No claim is made that the underlying OpenSSL build is a FIPS 140-3 validated module."],
        },
        {
            "id": "openssl-cli", "name": "OpenSSL command-line tool", "version": openssl_version(),
            "backend": openssl_bin(), "used": bool(openssl_bin()),
            "verified_algorithms": sorted(openssl_algorithms()),
            "notes": ["Executed as a subprocess (fixed arguments, temporary directory, timeout).",
                      "Availability depends on the host's OpenSSL build (PQC needs 3.5 or newer).",
                      "Subprocess timings include process start-up, so they are not primitive speeds."],
        },
        {
            "id": "liboqs", "name": "Open Quantum Safe liboqs / liboqs-python", "version": None,
            "backend": None, "used": False, "installed": liboqs_installed, "verified_algorithms": [],
            "notes": ["Evaluated but not installed: requires a native liboqs build (cmake) and the Python "
                      "wrapper may download and build it - treat as a supply-chain decision.",
                      "The project is aimed at research and prototyping; read its current README for "
                      "production guidance and supported algorithm list before adopting.",
                      "Recommended next step: add it as an INDEPENDENT implementation to cross-check "
                      "the OpenSSL-based results."],
        },
    ]


def providers_for(name: str) -> list[str]:
    out = []
    if name in cryptography_algorithms():
        out.append("cryptography")
    if name in openssl_algorithms():
        out.append("openssl-cli")
    return out
