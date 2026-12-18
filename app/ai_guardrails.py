"""Independent validation of ANY recommendation output (LLM or rule-based).

Guardrails treat model output as untrusted. They do not make an LLM correct; they make it
impossible for an output to (a) invent facts/dependencies/identifiers/algorithms, (b) cite
sources that were not retrieved, (c) overclaim ("quantum-safe", "compliant"), (d) propose a
phase further than the evidence allows, (e) imply automatic production change, or (f) smuggle
links. Whatever passes still goes to a human for approval.
"""
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.ai_context import PHASES, AssessmentContext
from app.knowledge_service import Passage

PhaseName = Literal[PHASES[0], PHASES[1], PHASES[2], PHASES[3]]  # type: ignore[valid-type]


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["evidence", "assessment", "pilot", "policy", "remediation"]
    action: str = Field(min_length=10, max_length=400)
    rationale: str = Field(min_length=10, max_length=600)
    fact_ids: list[str] = Field(min_length=1, max_length=8)
    citation_ids: list[str] = Field(default_factory=list, max_length=6)


class AiOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_explanation: str = Field(min_length=20, max_length=1200)
    dependency_impact: str = Field(min_length=10, max_length=900)
    suggested_phase: PhaseName
    missing_evidence_ids: list[str] = Field(default_factory=list, max_length=20)
    assumption_ids: list[str] = Field(default_factory=list, max_length=10)
    required_human_approvals: list[str] = Field(min_length=1, max_length=8)
    recommendations: list[Recommendation] = Field(min_length=1, max_length=10)

    def text_fields(self) -> list[str]:
        out = [self.risk_explanation, self.dependency_impact, *self.required_human_approvals]
        for r in self.recommendations:
            out += [r.action, r.rationale]
        return out


_BANNED = ("quantum-safe", "quantum safe", "quantum-proof", "quantum proof", "quantum-resistant guarantee",
           "fully compliant", "compliant with", "guaranteed", "production-ready", "production ready",
           "unbreakable", "zero risk", "no residual risk", "risk-free", "approved for production")
_NEGATIONS = ("not ", "no ", "never ", "cannot ", "can't ", "n't ", "without ", "does not ", "do not ")
_AUTO_ACTION = re.compile(
    r"\b(automatically|auto-?)\s*(apply|applied|deploy|deployed|enable|enabled|rotate|migrate|migrated|change|roll\s?out|switch)", re.I)
_URL = re.compile(r"https?://|!\[|<\s*/?\s*(untrusted_document|system|script)", re.I)
_IDENT = re.compile(r"\b[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+-\d+[a-z]?\b")
_ALGO = re.compile(r"\b(?:ML-KEM-\d+|ML-DSA-\d+|SLH-DSA(?:-[A-Za-z0-9]+)*)\b")
_ALLOWED_EXTRA_IDENTS = re.compile(r"^(FIPS-\d+|TLS-1|SHA-\d+|AES-\d+|RSA-\d+|ECDSA-P\d+|ED-\d+)$", re.I)


def _negated(text: str, start: int) -> bool:
    window = text[max(0, start - 30):start].lower()
    return any(n in window for n in _NEGATIONS)


def text_violations(text: str, known_identifiers: set[str], catalogue_names: set[str]) -> list[str]:
    """Wording and reference checks shared by every AI output (assessments and chat): overclaims, implied automatic
    change, links/markup, identifiers and algorithms that are not in the fact base or approved catalogue."""
    v: list[str] = []
    lowered = text.lower()
    for phrase in _BANNED:
        for m in re.finditer(re.escape(phrase), lowered):
            if not _negated(lowered, m.start()):
                v.append(f"overclaim: '{phrase}'")
    if _AUTO_ACTION.search(text):
        v.append("implies an automatic change; all changes require human approval")
    if _URL.search(text):
        v.append("contains a link, image or markup that is not allowed")
    for ident in _IDENT.findall(text):
        if ident not in known_identifiers and ident not in catalogue_names and not _ALLOWED_EXTRA_IDENTS.match(ident):
            v.append(f"unknown identifier '{ident}' (not in the fact base)")
    for algo in _ALGO.findall(text):
        if algo not in catalogue_names and not any(n.startswith(algo) for n in catalogue_names):
            v.append(f"algorithm '{algo}' is not in the approved algorithm catalogue")
    return v


def validate(raw: object, ctx: AssessmentContext, passages: list[Passage]) -> tuple[AiOutput | None, list[str]]:
    """Return (validated output or None, violations)."""
    try:
        out = AiOutput.model_validate(raw)
    except ValidationError as exc:
        return None, [f"schema: {'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:8]]

    v: list[str] = []
    fact_ids = ctx.fact_ids()
    cited_ok = {p.cid for p in passages}
    me_ids = {m.id for m in ctx.missing_evidence}

    for i, r in enumerate(out.recommendations, start=1):
        for fid in r.fact_ids:
            if fid not in fact_ids:
                v.append(f"recommendation {i} cites unknown fact '{fid}'")
        for cid in r.citation_ids:
            if cid not in cited_ok:
                v.append(f"recommendation {i} cites '{cid}', which was not retrieved")
    for mid in out.missing_evidence_ids:
        if mid not in me_ids:
            v.append(f"unknown missing-evidence id '{mid}'")
    for aid in out.assumption_ids:
        if aid not in ctx.assumptions:
            v.append(f"unknown assumption id '{aid}'")
    if PHASES.index(out.suggested_phase) > ctx.max_phase_index:
        v.append(f"suggested phase '{out.suggested_phase}' is beyond what the evidence allows "
                 f"('{PHASES[ctx.max_phase_index]}' at most)")
    # Deterministic missing evidence must not be dropped silently when blocking.
    blocking = {m.id for m in ctx.missing_evidence if m.blocking}
    if blocking - set(out.missing_evidence_ids):
        v.append("output omits blocking missing evidence: " + ", ".join(sorted(blocking - set(out.missing_evidence_ids))))

    names = {c["name"] for c in ctx.catalogue}
    for text in out.text_fields():
        v.extend(text_violations(text, ctx.known_identifiers, names))
    return (out if not v else None), sorted(set(v))
