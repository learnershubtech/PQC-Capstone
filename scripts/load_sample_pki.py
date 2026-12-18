"""Load data/sample_pki.json into a RUNNING API (assets must exist first - import the sample CSV).

Usage:  PQC_TOKEN=<analyst access token> python3 scripts/load_sample_pki.py [http://127.0.0.1:8000]
The token comes from the environment so it never appears in shell history or source.
"""
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

base = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/")
if not base.startswith(("http://", "https://")):
    sys.exit("base URL must start with http:// or https://")
token = os.environ.get("PQC_TOKEN")
if not token:
    sys.exit("set PQC_TOKEN to an analyst access token")
data = json.loads((Path(__file__).parent.parent / "data" / "sample_pki.json").read_text())


def post(path, body):
    req = urllib.request.Request(
        base + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req) as r:  # nosec B310
            print(r.status, path)
    except urllib.error.HTTPError as e:
        print(e.code, path, e.read().decode()[:200])


for c in data["components"]:
    post("/pki/components", c)
for p in data["profiles"]:
    post("/pki/profiles", p)
for c in data["certificates"]:
    post("/pki/certificates", c)
for t in data["trust"]:
    t = dict(t)
    post(f"/pki/components/{t.pop('component_id')}/trust", t)
