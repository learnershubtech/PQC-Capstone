"""PQC demonstrations and cross-checks using MAINTAINED implementations only.

Nothing here implements a cryptographic primitive. Results are LIBRARY-LEVEL DEMONSTRATIONS:
they show that a maintained implementation round-trips correctly on this machine. They are not
evidence of protocol interoperability, product support, side-channel resistance, FIPS validation
or production readiness. Key material and shared secrets are never returned or logged.
"""
import hmac
import os
import socket
import subprocess  # nosec B404
import tempfile
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser

from app import pqc_providers as prov
from app import pqc_registry as reg

MESSAGE = b"SYNTHETIC demo message - no real data"
EVIDENCE_LEVEL = "library-level demonstration (not production evidence)"


class DemoUnavailable(Exception):
    pass


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class DemoResult:
    algorithm: str
    provider: str
    family: str
    ok: bool
    checks: list[Check] = field(default_factory=list)
    sizes: dict[str, int] = field(default_factory=dict)
    timings_ms: dict[str, float] = field(default_factory=dict)
    evidence_level: str = EVIDENCE_LEVEL
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 3)


def _size_checks(info: reg.AlgorithmInfo, public_key: int, output: int) -> list[Check]:
    return [
        Check("public key size matches FIPS-defined size", public_key == info.public_key_bytes,
              f"{public_key} vs {info.public_key_bytes}"),
        Check("ciphertext size matches FIPS-defined size" if info.family == "KEM"
              else "signature size matches FIPS-defined size", output == info.output_bytes,
              f"{output} vs {info.output_bytes}"),
    ]


@contextmanager
def _tmp():
    with tempfile.TemporaryDirectory(prefix="pqc-demo-") as d:
        os.chmod(d, 0o700)
        yield d


def _read(d: str, name: str) -> bytes:
    with open(os.path.join(d, name), "rb") as fh:
        return fh.read()


def _write(d: str, name: str, data: bytes) -> None:
    with open(os.path.join(d, name), "wb") as fh:
        fh.write(data)


def _flip(data: bytes) -> bytes:
    return bytes([data[0] ^ 0x01]) + data[1:]


# ------------------------------- cryptography provider -------------------------------
def _kem_crypto(info):
    cls = prov.cryptography_algorithms()[info.name]
    t = time.perf_counter(); priv = cls.generate(); keygen = _ms(t)
    pub = priv.public_key()
    t = time.perf_counter(); secret, ct = pub.encapsulate(); enc = _ms(t)
    t = time.perf_counter(); recovered = priv.decapsulate(ct); dec = _ms(t)
    other = priv.decapsulate(_flip(ct))  # ML-KEM uses implicit rejection: no error, different secret
    checks = _size_checks(info, len(pub.public_bytes_raw()), len(ct)) + [
        Check("shared secrets match", hmac.compare_digest(secret, recovered)),
        Check("shared secret is 32 bytes", len(secret) == info.shared_secret_bytes),
        Check("tampered ciphertext yields a different secret (implicit rejection)",
              not hmac.compare_digest(secret, other)),
    ]
    return checks, {"public_key": len(pub.public_bytes_raw()), "ciphertext": len(ct),
                    "shared_secret": len(secret)}, {"keygen": keygen, "encapsulate": enc, "decapsulate": dec}


def _sig_crypto(info):
    cls = prov.cryptography_algorithms()[info.name]
    t = time.perf_counter(); priv = cls.generate(); keygen = _ms(t)
    pub = priv.public_key()
    t = time.perf_counter(); sig = priv.sign(MESSAGE); sign = _ms(t)
    t = time.perf_counter(); pub.verify(sig, MESSAGE); verify = _ms(t)

    def rejects(message, signature):
        try:
            pub.verify(signature, message)
            return False
        except InvalidSignature:
            return True

    checks = _size_checks(info, len(pub.public_bytes_raw()), len(sig)) + [
        Check("valid signature verifies", True),
        Check("tampered message is rejected", rejects(MESSAGE + b"!", sig)),
        Check("tampered signature is rejected", rejects(MESSAGE, _flip(sig))),
    ]
    return checks, {"public_key": len(pub.public_bytes_raw()), "signature": len(sig)}, {
        "keygen": keygen, "sign": sign, "verify": verify}


# ------------------------------- OpenSSL CLI provider -------------------------------
def _cli_keypair(d, name):
    prov.run_openssl(["genpkey", "-algorithm", name, "-out", "key.pem"], cwd=d)
    prov.run_openssl(["pkey", "-in", "key.pem", "-pubout", "-out", "pub.pem"], cwd=d)
    prov.run_openssl(["pkey", "-in", "key.pem", "-pubout", "-outform", "DER", "-out", "pub.der"], cwd=d)
    return prov.der_spki_raw_key_length(_read(d, "pub.der"))


def _kem_cli(info):
    with _tmp() as d:
        t = time.perf_counter(); pk_len = _cli_keypair(d, info.name); keygen = _ms(t)
        t = time.perf_counter()
        prov.run_openssl(["pkeyutl", "-encap", "-pubin", "-inkey", "pub.pem", "-out", "ct", "-secret", "ss"], cwd=d)
        enc = _ms(t)
        t = time.perf_counter()
        prov.run_openssl(["pkeyutl", "-decap", "-inkey", "key.pem", "-in", "ct", "-secret", "ss2"], cwd=d)
        dec = _ms(t)
        ct, ss, ss2 = _read(d, "ct"), _read(d, "ss"), _read(d, "ss2")
        _write(d, "ct_bad", _flip(ct))
        bad = prov.run_openssl(["pkeyutl", "-decap", "-inkey", "key.pem", "-in", "ct_bad", "-secret", "ss3"],
                               cwd=d, check=False)
        different = bad.returncode == 0 and not hmac.compare_digest(ss, _read(d, "ss3"))
    checks = _size_checks(info, pk_len, len(ct)) + [
        Check("shared secrets match", hmac.compare_digest(ss, ss2)),
        Check("shared secret is 32 bytes", len(ss) == info.shared_secret_bytes),
        Check("tampered ciphertext yields a different secret (implicit rejection)", different),
    ]
    return checks, {"public_key": pk_len, "ciphertext": len(ct), "shared_secret": len(ss)}, {
        "keygen": keygen, "encapsulate": enc, "decapsulate": dec}


def _sig_cli(info):
    with _tmp() as d:
        t = time.perf_counter(); pk_len = _cli_keypair(d, info.name); keygen = _ms(t)
        _write(d, "msg", MESSAGE)
        t = time.perf_counter()
        prov.run_openssl(["pkeyutl", "-sign", "-inkey", "key.pem", "-rawin", "-in", "msg", "-out", "sig"], cwd=d)
        sign = _ms(t)
        sig = _read(d, "sig")
        verify_args = ["pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-rawin", "-in", "msg", "-sigfile", "sig"]
        t = time.perf_counter(); good = prov.run_openssl(verify_args, cwd=d, check=False); verify = _ms(t)
        _write(d, "msg_bad", MESSAGE + b"!"); _write(d, "sig_bad", _flip(sig))
        bad_msg = prov.run_openssl(["pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-rawin", "-in",
                                    "msg_bad", "-sigfile", "sig"], cwd=d, check=False)
        bad_sig = prov.run_openssl(["pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-rawin", "-in",
                                    "msg", "-sigfile", "sig_bad"], cwd=d, check=False)
    checks = _size_checks(info, pk_len, len(sig)) + [
        Check("valid signature verifies", good.returncode == 0),
        Check("tampered message is rejected", bad_msg.returncode != 0),
        Check("tampered signature is rejected", bad_sig.returncode != 0),
    ]
    return checks, {"public_key": pk_len, "signature": len(sig)}, {"keygen": keygen, "sign": sign, "verify": verify}


def run_demo(name: str, provider: str | None = None) -> DemoResult:
    info = reg.get(name)
    if info is None:
        raise DemoUnavailable(f"unknown algorithm '{name}'")
    available = prov.providers_for(name)
    if provider and provider not in available:
        raise DemoUnavailable(f"provider '{provider}' cannot run {name} here (available: {available or 'none'})")
    chosen = provider or (available[0] if available else None)
    if chosen is None:
        raise DemoUnavailable(f"no verified provider for {name} in this environment")
    try:
        if chosen == "cryptography":
            checks, sizes, timings = (_kem_crypto if info.family == "KEM" else _sig_crypto)(info)
        else:
            checks, sizes, timings = (_kem_cli if info.family == "KEM" else _sig_cli)(info)
    except prov.ProviderError as exc:
        raise DemoUnavailable(str(exc)) from exc
    notes = ["Ephemeral keys were generated in memory or a private temp directory and discarded; "
             "no key material or shared secret is returned."]
    if chosen == "openssl-cli":
        notes.append("Timings include OpenSSL process start-up.")
    return DemoResult(name, chosen, info.family, all(c.passed for c in checks), checks, sizes, timings, notes=notes)


# ------------------------------- library cross-checks -------------------------------
def _attempt(label, fn) -> Check:
    try:
        return Check(label, bool(fn()))
    except Exception as exc:  # noqa: BLE001 - report honestly instead of crashing
        return Check(label, False, f"{type(exc).__name__}: {str(exc)[:150]}")


def cross_check(name: str) -> dict:
    """Same-keys-different-code-path checks between PyCA cryptography and the OpenSSL CLI.

    CAVEAT (returned to callers): both sit on the OpenSSL code base, so this is NOT an independent
    implementation cross-check. It proves encoding/API consistency, not independent correctness.
    """
    info = reg.get(name)
    if info is None or name not in prov.cryptography_algorithms() or name not in prov.openssl_algorithms():
        raise DemoUnavailable(f"{name} needs both providers; available: {prov.providers_for(name) or 'none'}")
    cls = prov.cryptography_algorithms()[name]
    checks: list[Check] = []
    with _tmp() as d:
        if info.family == "Signature":
            priv = cls.generate()
            _write(d, "msg", MESSAGE)
            _write(d, "pub.der", priv.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo))
            _write(d, "sig", priv.sign(MESSAGE))
            checks.append(_attempt("cryptography signs -> OpenSSL verifies", lambda: prov.run_openssl(
                ["pkeyutl", "-verify", "-pubin", "-inkey", "pub.der", "-keyform", "DER", "-rawin", "-in", "msg",
                 "-sigfile", "sig"], cwd=d).returncode == 0))
            _cli_keypair(d, name)
            prov.run_openssl(["pkeyutl", "-sign", "-inkey", "key.pem", "-rawin", "-in", "msg", "-out", "sig2"], cwd=d)

            def reverse():
                pub = ser.load_der_public_key(_read(d, "pub.der"))
                pub.verify(_read(d, "sig2"), MESSAGE)
                return True

            checks.append(_attempt("OpenSSL signs -> cryptography verifies", reverse))
        else:
            priv = cls.generate()
            secret, ct = priv.public_key().encapsulate()
            _write(d, "priv.pem", priv.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
            _write(d, "ct", ct)
            checks.append(_attempt("cryptography encapsulates -> OpenSSL decapsulates same secret", lambda: (
                prov.run_openssl(["pkeyutl", "-decap", "-inkey", "priv.pem", "-in", "ct", "-secret", "ss"], cwd=d),
                hmac.compare_digest(_read(d, "ss"), secret))[1]))
            _cli_keypair(d, name)

            def reverse():
                pub = ser.load_der_public_key(_read(d, "pub.der"))
                s2, ct2 = pub.encapsulate()
                _write(d, "ct2", ct2)
                prov.run_openssl(["pkeyutl", "-decap", "-inkey", "key.pem", "-in", "ct2", "-secret", "ss2"], cwd=d)
                return hmac.compare_digest(_read(d, "ss2"), s2)

            checks.append(_attempt("OpenSSL key -> cryptography encapsulates -> OpenSSL decapsulates", reverse))
    return {
        "algorithm": name, "ok": all(c.passed for c in checks), "checks": [asdict(c) for c in checks],
        "evidence_level": "library-level cross-check between two front-ends of the SAME OpenSSL code base",
        "caveat": "Not an independent-implementation test. Add liboqs and NIST ACVP known-answer tests "
                  "for independent evidence.",
    }


# ------------------------------- loopback TLS 1.3 handshake -------------------------------
KEX_GROUPS = ("X25519", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
CERT_ALGORITHMS = ("EC-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def tls_check(kex_group: str, certificate_algorithm: str) -> dict:
    """One real TLS 1.3 handshake, OpenSSL client <-> OpenSSL server, on 127.0.0.1 only."""
    if kex_group not in KEX_GROUPS or certificate_algorithm not in CERT_ALGORITHMS:
        raise DemoUnavailable("unsupported kex_group or certificate_algorithm")
    if not prov.openssl_bin():
        raise DemoUnavailable("openssl executable not found")
    with _tmp() as d:
        key_args = (["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"] if certificate_algorithm == "EC-P256"
                    else ["-newkey", certificate_algorithm])
        try:
            prov.run_openssl(["req", "-x509", *key_args, "-keyout", "k.pem", "-out", "c.pem", "-nodes",
                              "-subj", "/CN=localhost", "-days", "1"], cwd=d)
            cert_text = prov.run_openssl(["x509", "-in", "c.pem", "-noout", "-text"], cwd=d).stdout
        except prov.ProviderError as exc:
            raise DemoUnavailable(str(exc)) from exc
        cert_size = os.path.getsize(os.path.join(d, "c.pem"))
        sig_alg = next((ln.split(":", 1)[1].strip() for ln in cert_text.splitlines()
                        if "Signature Algorithm" in ln), "unknown")
        port = _free_port()
        server = subprocess.Popen(  # nosec B603
            [prov.openssl_bin(), "s_server", "-accept", f"127.0.0.1:{port}", "-cert", "c.pem", "-key", "k.pem",
             "-tls1_3", "-groups", kex_group, "-naccept", "1", "-quiet"],
            cwd=d, env={"PATH": os.environ.get("PATH", ""), "HOME": d, "OPENSSL_CONF": os.devnull},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            # Do NOT probe the port with a connection: -naccept 1 would spend its only accept on it.
            client = None
            for _ in range(15):
                time.sleep(0.2)
                client = prov.run_openssl(
                    ["s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3", "-groups", kex_group,
                     "-CAfile", "c.pem", "-verify_return_error", "-brief"], cwd=d, timeout=20, check=False)
                if "refused" not in client.stderr.lower():  # listener not up yet -> retry
                    break
            output, error = client.stdout, client.stderr
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
    text = output + error

    def find(prefix):
        return next((ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith(prefix)), None)

    result = {
        "requested_kex_group": kex_group, "certificate_algorithm": certificate_algorithm,
        "certificate_signature_algorithm": sig_alg, "certificate_pem_bytes": cert_size,
        "negotiated_protocol": find("Protocol version"), "negotiated_group": find("Negotiated TLS1.3 group"),
        "negotiated_group_source": "reported by s_client",
        "peer_signature_type": find("Signature type"),
        "verification": find("Verification"),
    }
    if (result["negotiated_group"] is None and result["negotiated_protocol"] == "TLSv1.3"
            and (result["verification"] or "").upper().startswith("OK")):
        # Older/default groups are not printed by s_client; both sides offered ONLY this group,
        # so a completed TLS 1.3 handshake implies it.
        result["negotiated_group"] = kex_group
        result["negotiated_group_source"] = "inferred: both endpoints were restricted to this single group"
    result["ok"] = (result["negotiated_protocol"] == "TLSv1.3" and result["negotiated_group"] == kex_group
                    and (result["verification"] or "").upper().startswith("OK"))
    result["evidence_level"] = "protocol-level handshake, OpenSSL client to OpenSSL server on loopback"
    result["caveat"] = ("Says nothing about browsers, load balancers, middleboxes, HSMs or CAs. "
                        "The certificate is an ephemeral self-signed test certificate.")
    return result
