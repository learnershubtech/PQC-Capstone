"""Terminal chatbot for the analyst chat endpoint (POST /ai/chat). SYNTHETIC data only in this prototype.

Credentials: a bearer token is read from the environment variable PQC_TOKEN (never typed into this script or stored by it):

    export PQC_TOKEN=$(...your own token command...)
    python scripts/chat_cli.py                       # offline-rules (deterministic, nothing leaves the machine)
    python scripts/chat_cli.py --provider ollama     # needs the analyst role and PQC_AI_LOCAL_ENABLED=true on the server

Environment: PQC_API_URL (default http://127.0.0.1:8001). Type 'exit' to quit. The conversation is not stored by the server;
each question is answered independently (there is no memory between questions).
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse


def ask(base: str, token: str, question: str, provider: str) -> dict:
    if urlparse(base).scheme not in ("http", "https"):
        raise SystemExit("PQC_API_URL must start with http:// or https://")
    req = urllib.request.Request(
        base.rstrip("/") + "/ai/chat", data=json.dumps({"question": question, "provider": provider}).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:  # noqa: S310  # nosec B310 - scheme checked above
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:300]
        raise SystemExit(f"HTTP {exc.code}: {detail}") from None
    except urllib.error.URLError as exc:
        raise SystemExit(f"could not reach {base}: {exc.reason}") from None


def show(r: dict) -> None:
    print(f"\n{r['answer']}\n")
    meta = f"[{r['confidence']} | {r['provider']}{'' if r['is_llm'] else ' (no LLM)'}"
    if r.get("fallback_reason"):
        meta += f" | fell back: {r['fallback_reason'][:120]}"
    print(meta + f" | facts {', '.join(f['id'] for f in r['facts_used'])}"
          + (f" | refs {', '.join(c['id'] + ' ' + c['title'] for c in r['citations'])}" if r["citations"] else "") + "]\n")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--provider", choices=["offline-rules", "anthropic", "ollama"], default="offline-rules")
    ap.add_argument("--api", default=os.environ.get("PQC_API_URL", "http://127.0.0.1:8001"))
    ap.add_argument("question", nargs="*", help="ask one question and exit (omit for an interactive session)")
    args = ap.parse_args()
    token = os.environ.get("PQC_TOKEN", "")
    if not token:
        sys.exit("set PQC_TOKEN to a bearer token for the API first (see docs/keycloak.md)")
    if args.question:
        show(ask(args.api, token, " ".join(args.question), args.provider))
        return
    print(f"Analyst chat ({args.provider}) against {args.api}. Synthetic data. Type 'exit' to quit.")
    while True:
        try:
            q = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if q.lower() in ("exit", "quit"):
            break
        if q:
            show(ask(args.api, token, q, args.provider))


if __name__ == "__main__":
    main()
