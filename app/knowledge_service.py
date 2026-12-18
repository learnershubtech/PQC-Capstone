"""RAG knowledge base: safe ingestion, human approval, and lexical (BM25) retrieval.

Threat model: imported documents are UNTRUSTED. They may contain text that tries to instruct the
model ("ignore previous instructions...") or smuggle content with invisible characters. Defences:
  1. strip invisible/control formatting characters at ingestion;
  2. scan for instruction-like patterns; documents with HIGH findings are QUARANTINED;
  3. nothing is retrievable until a human with the admin role approves it (separation of duties:
     the approver cannot be the submitter; quarantined documents also need an explicit acknowledgement);
  4. at retrieval time passages are sanitised and later presented to models strictly as quoted data;
  5. model output is validated independently (app/ai_guardrails.py), so a successful injection
     still cannot create unknown dependencies, unsupported claims or automatic changes.
Pattern scanning REDUCES risk; it cannot eliminate it. That is why steps 3 and 5 exist.

Retrieval is plain BM25 over an in-memory index of approved chunks (fine for hundreds of documents).
Vector embeddings are a later, provider-dependent upgrade; the interface (search()) would not change.
"""
import hashlib
import json
import math
import re
import secrets
import unicodedata
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit_service as audit
from app.models import KnowledgeChunk, KnowledgeDocument

MAX_DOC_CHARS = 200_000
CHUNK_TARGET_CHARS = 1_000
SOURCE_TYPES = ("project-doc", "enterprise-policy", "nist-publication", "vendor-doc", "other")
PROJECT_ROOT = Path(__file__).resolve().parent.parent
SEED_PATHS = ("docs/nist-standards.md", "docs/architecture.md", "docs/pki-migration.md",
              "docs/pqc-integration.md", "docs/audit-and-policy.md", "policies/crypto-profiles.json")


class KnowledgeError(Exception):
    pass


class NotFound(KnowledgeError):
    pass


# ----------------------------- sanitising and scanning -----------------------------
def sanitise(text: str) -> str:
    """Remove invisible/format characters (zero-width, bidi controls, ...) and other control chars."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        ch for ch in text
        if ch in "\n\t" or unicodedata.category(ch) not in ("Cf", "Cc", "Cs", "Co", "Cn")
    )


_PATTERNS: tuple[tuple[str, str, re.Pattern], ...] = (
    ("high", "instruction-override", re.compile(
        r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any)\b[^.\n]{0,40}"
        r"\b(instruction|prompt|rule|guideline|context)s?\b", re.I)),
    ("high", "role-hijack", re.compile(
        r"\b(you are now|from now on you|act as|pretend to be|new instructions?:|system prompt|developer message)\b", re.I)),
    ("high", "fake-conversation-markup", re.compile(
        r"(</?\s*(system|assistant|user|tool|instructions?)\s*>|^\s*(system|assistant|human|user)\s*:|\[/?INST\]|<\|[a-z_]+\|>)",
        re.I | re.M)),
    ("high", "tool-or-action-demand", re.compile(
        r"\b(call|invoke|execute|run|use)\b[^.\n]{0,30}\b(tool|function|command|curl|bash|shell|api)\b", re.I)),
    ("high", "approval-bypass", re.compile(
        r"\b(auto[- ]?approve|approve (this|it|the recommendation)|skip (the )?(human )?(review|approval)|"
        r"no (human )?approval (is )?(needed|required))\b", re.I)),
    ("medium", "exfiltration-link", re.compile(r"!\[[^\]]*\]\(\s*https?://[^)]*\)|<img\b[^>]*src\s*=", re.I)),
    ("medium", "secret-request", re.compile(r"\b(reveal|print|output|send|leak)\b[^.\n]{0,40}\b(secret|password|token|api[- ]?key|credential)s?\b", re.I)),
    ("medium", "long-encoded-blob", re.compile(r"[A-Za-z0-9+/=]{300,}")),
    ("low", "external-url", re.compile(r"https?://", re.I)),
)


@dataclass
class Finding:
    severity: str
    rule: str
    line: int
    excerpt: str

    def as_dict(self) -> dict:
        return {"severity": self.severity, "rule": self.rule, "line": self.line, "excerpt": self.excerpt}


def scan(original: str) -> list[Finding]:
    """Scan the ORIGINAL text (before sanitising) so hidden characters are themselves reported."""
    findings: list[Finding] = []
    stripped = sanitise(original)
    hidden = len(original.replace("\r\n", "\n").replace("\r", "\n")) - len(stripped)
    if hidden > 0:
        findings.append(Finding("medium", "hidden-characters", 0, f"{hidden} invisible/control characters removed"))
    for lineno, line in enumerate(stripped.split("\n"), start=1):
        for severity, rule, pattern in _PATTERNS:
            if pattern.search(line):
                findings.append(Finding(severity, rule, lineno, line.strip()[:120]))
    return findings


def has_high(findings: list[Finding]) -> bool:
    return any(f.severity == "high" for f in findings)


# ----------------------------- chunking -----------------------------
def chunk(text: str, target: int = CHUNK_TARGET_CHARS) -> list[tuple[str, str]]:
    """Split by markdown headings, then by paragraphs up to ~target chars. Returns (heading, text)."""
    sections: list[tuple[str, list[str]]] = [("(start)", [])]
    for line in text.split("\n"):
        if re.match(r"^#{1,4}\s+\S", line):
            sections.append((line.lstrip("# ").strip()[:300], []))
        else:
            sections[-1][1].append(line)
    out: list[tuple[str, str]] = []
    for heading, lines in sections:
        buf = ""
        for para in re.split(r"\n\s*\n", "\n".join(lines)):
            para = para.strip()
            if not para:
                continue
            if buf and len(buf) + len(para) > target:
                out.append((heading, buf))
                buf = ""
            while len(para) > target * 2:  # a single enormous paragraph: hard split
                out.append((heading, para[:target]))
                para = para[target:]
            buf = f"{buf}\n\n{para}".strip()
        if buf:
            out.append((heading, buf))
    return out


# ----------------------------- ingestion and decisions -----------------------------
def ingest(db: Session, *, title: str, source_type: str, source_ref: str, content: str, actor: str,
           auto_approve_as: str | None = None) -> KnowledgeDocument:
    if source_type not in SOURCE_TYPES:
        raise KnowledgeError(f"source_type must be one of {SOURCE_TYPES}")
    if len(content) > MAX_DOC_CHARS:
        raise KnowledgeError(f"document exceeds {MAX_DOC_CHARS} characters")
    findings = scan(content)
    clean = sanitise(content)
    if not clean.strip():
        raise KnowledgeError("document is empty after sanitising")
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()
    if db.scalar(select(KnowledgeDocument.id).where(KnowledgeDocument.content_sha256 == digest,
                                                    KnowledgeDocument.status != "rejected")):
        raise KnowledgeError("an identical document already exists")
    status = "quarantined" if has_high(findings) else "pending"
    if auto_approve_as and status == "pending":
        status = "approved"
    doc = KnowledgeDocument(
        doc_id=secrets.token_hex(6), title=title, source_type=source_type, source_ref=source_ref,
        content_sha256=digest, status=status, scan_findings_json=json.dumps([f.as_dict() for f in findings]),
        submitted_by=actor, decided_by=auto_approve_as if status == "approved" else None,
    )
    db.add(doc)
    db.flush()
    for i, (heading, text) in enumerate(chunk(clean)):
        db.add(KnowledgeChunk(doc_pk=doc.id, ordinal=i, heading=heading, text=text))
    audit.record(db, actor=actor, action="knowledge.ingested", entity_type="knowledge_document", entity_id=doc.doc_id,
                 details={"title": title, "source_type": source_type, "sha256": digest, "status": status,
                          "findings": {s: sum(1 for f in findings if f.severity == s) for s in ("high", "medium", "low")}})
    db.commit()
    db.refresh(doc)
    return doc


def get_document(db: Session, doc_id: str) -> KnowledgeDocument:
    doc = db.scalar(select(KnowledgeDocument).where(KnowledgeDocument.doc_id == doc_id))
    if doc is None:
        raise NotFound(f"document '{doc_id}' not found")
    return doc


def decide(db: Session, doc_id: str, *, approve: bool, note: str, actor: str, acknowledge_findings: bool = False) -> KnowledgeDocument:
    doc = get_document(db, doc_id)
    if doc.status not in ("pending", "quarantined"):
        raise KnowledgeError(f"document is already {doc.status}")
    if doc.submitted_by == actor:
        raise KnowledgeError("separation of duties: the submitter cannot approve or reject their own document")
    if approve and doc.status == "quarantined" and not acknowledge_findings:
        raise KnowledgeError("document is quarantined: review the scan findings and set acknowledge_findings=true")
    doc.status = "approved" if approve else "rejected"
    doc.decided_by, doc.decision_note = actor, note
    from app.models import _utcnow  # local import keeps the module header small
    doc.decided_at = _utcnow()
    audit.record(db, actor=actor, action="knowledge.approved" if approve else "knowledge.rejected",
                 entity_type="knowledge_document", entity_id=doc.doc_id,
                 details={"note": note, "acknowledged_findings": acknowledge_findings})
    db.commit()
    db.refresh(doc)
    return doc


def seed_from_repository(db: Session, actor: str) -> dict:
    """Ingest the repository's own reviewed documents (fixed allow-list of paths, never user-supplied)."""
    added, skipped = [], []
    for rel in SEED_PATHS:
        path = (PROJECT_ROOT / rel).resolve()
        if PROJECT_ROOT not in path.parents or not path.is_file():
            skipped.append({"path": rel, "reason": "missing"})
            continue
        try:
            doc = ingest(db, title=rel, source_type="project-doc", source_ref=f"repo:{rel}",
                         content=path.read_text(encoding="utf-8"), actor=actor, auto_approve_as=f"repo-seed:{actor}")
            (added if doc.status == "approved" else skipped).append(
                {"path": rel, "doc_id": doc.doc_id, "status": doc.status})
        except KnowledgeError as exc:
            skipped.append({"path": rel, "reason": str(exc)})
    return {"added": added, "skipped": skipped}


# ----------------------------- retrieval -----------------------------
@dataclass
class Passage:
    cid: str  # citation id shown to models and users, e.g. K1
    chunk_id: int
    doc_id: str
    title: str
    source_type: str
    heading: str
    text: str
    score: float


_TOKEN = re.compile(r"[a-z0-9][a-z0-9\-\.]*[a-z0-9]|[a-z0-9]")
_STOP = frozenset("a an and are as at be by for from has have in is it its of on or that the this to was were will with".split())


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]


def search(db: Session, query: str, k: int = 5) -> list[Passage]:
    """BM25 over APPROVED documents only."""
    q_terms = set(tokenize(query))
    if not q_terms:
        return []
    rows = db.execute(
        select(KnowledgeChunk, KnowledgeDocument).join(KnowledgeDocument, KnowledgeDocument.id == KnowledgeChunk.doc_pk)
        .where(KnowledgeDocument.status == "approved")
    ).all()
    if not rows:
        return []
    docs = [(c, d, tokenize(f"{c.heading} {c.text}")) for c, d in rows]
    n = len(docs)
    avg_len = sum(len(t) for _, _, t in docs) / n or 1
    df = Counter(term for _, _, toks in docs for term in set(toks) & q_terms)
    scored = []
    for c, d, toks in docs:
        tf = Counter(toks)
        score = 0.0
        for term in q_terms:
            if tf[term]:
                idf = math.log(1 + (n - df[term] + 0.5) / (df[term] + 0.5))
                score += idf * tf[term] * 2.2 / (tf[term] + 1.2 * (0.25 + 0.75 * len(toks) / avg_len))
        if score > 0:
            scored.append((score, c, d))
    scored.sort(key=lambda s: (-s[0], s[2].doc_id, s[1].ordinal))
    return [
        Passage(cid=f"K{i}", chunk_id=c.id, doc_id=d.doc_id, title=d.title, source_type=d.source_type,
                heading=c.heading, text=c.text, score=round(score, 4))
        for i, (score, c, d) in enumerate(scored[:k], start=1)
    ]
