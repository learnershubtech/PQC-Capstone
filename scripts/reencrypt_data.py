"""Encrypt existing plaintext fields / rotate to the active key.

Usage (keys come from the environment, never arguments):
  PQC_DATA_KEYS="new:<key>,old:<key>" python scripts/reencrypt_data.py
Keep the old key in PQC_DATA_KEYS until this finishes; remove it afterwards. Back up the database first.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import encryption, maintenance  # noqa: E402
from app.database import SessionLocal  # noqa: E402

if not encryption.keyring():
    sys.exit("no key configured: set PQC_DATA_KEYS or PQC_DATA_KEY")
with SessionLocal() as db:
    print(maintenance.reencrypt_all(db, actor="maintenance-script"))
print("done; active key:", encryption.status()["active_key_id"])
