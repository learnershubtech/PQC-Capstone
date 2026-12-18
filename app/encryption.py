"""Field-level encryption at rest (AES-256-GCM via the maintained `cryptography` library).

WHAT THIS DOES: sensitive free-text columns are stored as `enc1:<key id>:<base64url(nonce || ciphertext+tag)>`.
A stolen database file or backup does not reveal those fields without the key. Each ciphertext is bound (as AAD)
to its table.column, so it cannot be copied into another column undetected, and any tampering fails closed.

WHAT THIS DOES NOT DO:
  * It is not whole-database encryption. Identifiers, scores, environments, algorithm names, timestamps and the audit
    log remain readable (they are needed for filtering/sorting and for the audit hash chain).
  * The key lives in the application's environment. Anyone who can read the app's environment AND the database can
    decrypt. Use a secrets manager/KMS/HSM for the key in real use, and disk/database encryption in addition.
  * No per-row binding: an attacker with write access could swap two ciphertexts in the SAME column between rows.
  * Not a FIPS-validated module claim.

Keys (never in source):
  PQC_DATA_KEYS = "kid1:<base64 32 bytes>,kid2:<base64 32 bytes>"   first entry = active key; the rest decrypt old rows
  PQC_DATA_KEY  = "<base64 32 bytes>"                                 single key, id "k1" (used if PQC_DATA_KEYS unset)
  PQC_ENCRYPTION_REQUIRED=true                                        refuse to start/write without a key
Without a key (and not required) values are stored in plaintext - the prototype default - and a warning is reported
on the dashboard. Generate a key with:  python -c "import os,base64;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
"""
import base64
import binascii
import os
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import Text
from sqlalchemy.types import TypeDecorator

PREFIX = "enc1"
NONCE_BYTES = 12


class EncryptionError(Exception):
    """Misconfiguration, wrong key or tampered ciphertext. Never swallowed into plaintext."""


def _b64decode(value: str) -> bytes:
    padded = value.strip() + "=" * (-len(value.strip()) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise EncryptionError("encryption key is not valid base64") from exc


@lru_cache(maxsize=8)
def _parse(keys_env: str, single_env: str) -> tuple[tuple[str, bytes], ...]:
    entries: list[tuple[str, bytes]] = []
    if keys_env.strip():
        for part in keys_env.split(","):
            kid, sep, raw = part.strip().partition(":")
            if not sep or not kid or ":" in raw or "." in kid:
                raise EncryptionError("PQC_DATA_KEYS must look like 'kid1:<key>,kid2:<key>'")
            entries.append((kid, _b64decode(raw)))
    elif single_env.strip():
        entries.append(("k1", _b64decode(single_env)))
    for kid, key in entries:
        if len(key) != 32:
            raise EncryptionError(f"key '{kid}' must be exactly 32 bytes (AES-256)")
    if len({k for k, _ in entries}) != len(entries):
        raise EncryptionError("duplicate key ids")
    return tuple(entries)


def keyring() -> tuple[tuple[str, bytes], ...]:
    return _parse(os.environ.get("PQC_DATA_KEYS", ""), os.environ.get("PQC_DATA_KEY", ""))


def required() -> bool:
    return os.environ.get("PQC_ENCRYPTION_REQUIRED", "").lower() == "true"


def status() -> dict:
    ring = keyring()
    return {"field_level_encryption": "enabled" if ring else "disabled",
            "active_key_id": ring[0][0] if ring else None, "keys_loaded": len(ring), "required": required(),
            "scope": "selected free-text columns only; not whole-database encryption"}


def startup_check() -> None:
    if required() and not keyring():
        raise EncryptionError("PQC_ENCRYPTION_REQUIRED=true but no key is configured (PQC_DATA_KEYS / PQC_DATA_KEY)")
    keyring()  # validates formats early


def encrypt(plaintext: str, context: str) -> str:
    ring = keyring()
    if not ring:
        if required():
            raise EncryptionError("encryption is required but no key is configured")
        return plaintext
    kid, key = ring[0]
    nonce = os.urandom(NONCE_BYTES)
    blob = nonce + AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), context.encode())
    return f"{PREFIX}:{kid}:{base64.urlsafe_b64encode(blob).decode()}"


def is_encrypted(value: str) -> bool:
    return value.startswith(PREFIX + ":")


def decrypt(stored: str, context: str) -> str:
    if not is_encrypted(stored):
        return stored  # legacy plaintext row written before encryption was enabled
    try:
        _, kid, payload = stored.split(":", 2)
    except ValueError as exc:
        raise EncryptionError("malformed ciphertext") from exc
    key = dict(keyring()).get(kid)
    if key is None:
        raise EncryptionError(f"no key available for key id '{kid}'")
    blob = _b64decode(payload)
    if len(blob) < NONCE_BYTES + 16:
        raise EncryptionError("ciphertext too short")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], context.encode()).decode("utf-8")
    except InvalidTag as exc:
        raise EncryptionError("decryption failed: wrong key, wrong column, or data was modified") from exc


class EncryptedText(TypeDecorator):
    """Text column stored encrypted when a key is configured. `context` must be unique per column."""

    impl = Text
    cache_ok = True

    def __init__(self, context: str):
        super().__init__()
        self.context = context

    def process_bind_param(self, value, dialect):
        return None if value is None else encrypt(value, self.context)

    def process_result_value(self, value, dialect):
        return None if value is None else decrypt(value, self.context)
