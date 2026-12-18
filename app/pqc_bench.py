"""Indicative micro-benchmarks. NOT performance evidence for any production system.

Single machine, single thread, Python call overhead included, no warm-up control, no network.
Use them to compare ORDERS OF MAGNITUDE (key/signature sizes, relative cost), then run proper
load tests in a representative environment before any architecture decision.
"""
import platform
import statistics
import sys
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, x25519

from app import pqc_demos as demos
from app import pqc_providers as prov

MAX_ITERATIONS_LIBRARY = 50
MAX_ITERATIONS_SUBPROCESS = 5


def _stats(samples: list[float]) -> dict[str, float]:
    return {"median": round(statistics.median(samples), 3), "mean": round(statistics.fmean(samples), 3),
            "min": round(min(samples), 3), "max": round(max(samples), 3)}


def environment() -> dict:
    return {"python": sys.version.split()[0], "machine": platform.machine(), "system": platform.system(),
            "openssl_cli": prov.openssl_version()}


def bench_pqc(name: str, iterations: int, provider: str | None = None) -> dict:
    chosen = provider or (prov.providers_for(name) or [None])[0]
    if chosen is None:
        raise demos.DemoUnavailable(f"no verified provider for {name}")
    cap = MAX_ITERATIONS_SUBPROCESS if chosen == "openssl-cli" else MAX_ITERATIONS_LIBRARY
    n = max(1, min(iterations, cap))
    runs = [demos.run_demo(name, chosen) for _ in range(n)]
    if not all(r.ok for r in runs):
        raise demos.DemoUnavailable(f"{name}: a demonstration check failed during benchmarking")
    ops = runs[0].timings_ms.keys()
    return {
        "algorithm": name, "provider": chosen, "iterations": n,
        "timings_ms": {op: _stats([r.timings_ms[op] for r in runs]) for op in ops},
        "sizes_bytes": runs[0].sizes, "includes_process_spawn_overhead": chosen == "openssl-cli",
    }


def _time(fn, n):
    samples = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t) * 1000)
    return _stats(samples)


def bench_classical(iterations: int) -> list[dict]:
    """Same measurement style for the algorithms PQC would replace, for size/cost comparison."""
    n = max(1, min(iterations, MAX_ITERATIONS_LIBRARY))
    msg = demos.MESSAGE
    out = []

    a, b = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    out.append({
        "algorithm": "X25519 (ECDH key agreement)", "provider": "cryptography", "iterations": n,
        "timings_ms": {"keygen": _time(x25519.X25519PrivateKey.generate, n),
                       "exchange": _time(lambda: a.exchange(b.public_key()), n)},
        "sizes_bytes": {"public_key": len(a.public_key().public_bytes_raw()), "shared_secret": 32},  # nosec B105
        "includes_process_spawn_overhead": False,
    })

    k = ec.generate_private_key(ec.SECP256R1())
    sig = k.sign(msg, ec.ECDSA(hashes.SHA256()))
    out.append({
        "algorithm": "ECDSA-P256", "provider": "cryptography", "iterations": n,
        "timings_ms": {"keygen": _time(lambda: ec.generate_private_key(ec.SECP256R1()), n),
                       "sign": _time(lambda: k.sign(msg, ec.ECDSA(hashes.SHA256())), n),
                       "verify": _time(lambda: k.public_key().verify(sig, msg, ec.ECDSA(hashes.SHA256())), n)},
        "sizes_bytes": {"public_key": len(k.public_key().public_bytes(
            ser.Encoding.X962, ser.PublicFormat.UncompressedPoint)), "signature_typical": len(sig)},
        "includes_process_spawn_overhead": False,
    })

    r = rsa.generate_private_key(65537, 2048)
    pad = padding.PKCS1v15()
    rsig = r.sign(msg, pad, hashes.SHA256())
    out.append({
        "algorithm": "RSA-2048", "provider": "cryptography", "iterations": n,
        "timings_ms": {"keygen": _time(lambda: rsa.generate_private_key(65537, 2048), min(n, 3)),
                       "sign": _time(lambda: r.sign(msg, pad, hashes.SHA256()), n),
                       "verify": _time(lambda: r.public_key().verify(rsig, msg, pad, hashes.SHA256()), n)},
        "sizes_bytes": {"public_key": len(r.public_key().public_bytes(
            ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)), "signature": len(rsig)},
        "includes_process_spawn_overhead": False,
    })
    return out


def run(algorithms: list[str], iterations: int, include_classical: bool) -> dict:
    results = [bench_pqc(a, iterations) for a in algorithms]
    if include_classical:
        results += bench_classical(iterations)
    return {
        "environment": environment(), "results": results,
        "disclaimer": ("Indicative single-machine micro-benchmarks. Not suitable for capacity planning or "
                       "product comparison. Subprocess-based results include OpenSSL process start-up."),
    }
