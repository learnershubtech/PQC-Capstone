"""PKI modelling and assessment.

Everything here is METADATA about an enterprise PKI plus project-defined assessment rules.
Findings are prioritisation aids, not compliance statements. PQC readiness is never inferred:
it exists only where someone records evidence for each of six separate dimensions.
"""
import re
from datetime import date

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit_service as audit
from app.models import (
    Asset,
    Certificate,
    CertificateProfile,
    PkiComponent,
    PqcReadinessRecord,
    TrustRelationship,
)
from app.policy_engine import is_pqc
from app.schemas import (
    CertificateCreate,
    CertificateRead,
    ComponentAssessment,
    Dimension,
    Finding,
    PkiAssessment,
    PkiComponentCreate,
    PkiComponentRead,
    ProfileCreate,
    ProfileRead,
    ReadinessCell,
    ReadinessCreate,
    TrustCreate,
)

# Project-defined planning horizon: a trust anchor that stays valid beyond this year while using
# only quantum-vulnerable algorithms is flagged. This is NOT a NIST-published date.
PLANNING_HORIZON_YEAR = 2035
EXPIRY_HIGH_DAYS, EXPIRY_MEDIUM_DAYS = 30, 90
MAX_CHAIN_DEPTH = 10

_VULNERABLE = ("RSA", "ECDSA", "ECDH", "ED25519", "ED448", "EDDSA", "DSA", "DH", "EC-", "P-256", "P-384", "P-521")


class PkiError(Exception):
    """Business-rule violation; message is safe to return to the client."""


class NotFound(PkiError):
    pass


def quantum_vulnerable(algorithm: str) -> bool:
    """True for classical public-key schemes broken by Shor's algorithm (RSA, EC, DH, EdDSA)."""
    upper = algorithm.upper()
    return not is_pqc(upper) and any(token in upper for token in _VULNERABLE)


def rsa_bits(algorithm: str) -> int | None:
    m = re.search(r"RSA[-_ ]?(\d{3,5})", algorithm.upper())
    return int(m.group(1)) if m else None


# ----------------------------- lookups -----------------------------
def get_component(db: Session, component_id: str) -> PkiComponent:
    row = db.scalar(select(PkiComponent).where(PkiComponent.component_id == component_id))
    if row is None:
        raise NotFound(f"PKI component '{component_id}' not found")
    return row


def _cid(db: Session, pk: int | None) -> str | None:
    if pk is None:
        return None
    return db.scalar(select(PkiComponent.component_id).where(PkiComponent.id == pk))


# ----------------------------- writes (all audited) -----------------------------
def create_component(db: Session, data: PkiComponentCreate, actor: str) -> PkiComponent:
    if db.scalar(select(PkiComponent.id).where(PkiComponent.component_id == data.component_id)):
        raise PkiError(f"component '{data.component_id}' already exists")
    parent = get_component(db, data.parent_component_id) if data.parent_component_id else None
    if parent is not None:
        if parent.kind == "Issuing CA":
            raise PkiError("an Issuing CA cannot be a parent")
        if data.kind == "Intermediate CA" and parent.kind != "Root CA" and parent.kind != "Intermediate CA":
            raise PkiError("invalid parent for an Intermediate CA")
    values = data.model_dump(exclude={"parent_component_id"})
    for key in ("kind", "key_storage", "status"):
        values[key] = getattr(data, key).value
    row = PkiComponent(**values, parent_pk=parent.id if parent else None)
    db.add(row)
    audit.record(db, actor=actor, action="pki.component_created", entity_type="pki_component",
                 entity_id=data.component_id, details={"kind": values["kind"], "parent": data.parent_component_id})
    db.commit()
    db.refresh(row)
    return row


def create_profile(db: Session, data: ProfileCreate, actor: str) -> CertificateProfile:
    if db.scalar(select(CertificateProfile.id).where(CertificateProfile.profile_id == data.profile_id)):
        raise PkiError(f"profile '{data.profile_id}' already exists")
    issuer = get_component(db, data.issuer_component_id)
    if issuer.kind == "Root CA":
        raise PkiError("profiles are offered by Issuing or Intermediate CAs, not directly by a Root CA")
    row = CertificateProfile(**data.model_dump(exclude={"issuer_component_id"}), issuer_pk=issuer.id)
    db.add(row)
    audit.record(db, actor=actor, action="pki.profile_created", entity_type="certificate_profile",
                 entity_id=data.profile_id, details={"issuer": data.issuer_component_id})
    db.commit()
    db.refresh(row)
    return row


def create_certificate(db: Session, data: CertificateCreate, actor: str) -> Certificate:
    issuer = get_component(db, data.issuer_component_id)
    if issuer.kind == "Root CA":
        raise PkiError("end-entity certificates should be issued by an Issuing CA, not a Root CA")
    if db.scalar(select(Certificate.id).where(Certificate.issuer_pk == issuer.id, Certificate.serial == data.serial)):
        raise PkiError("serial already exists for this issuer")
    profile = None
    if data.profile_id:
        profile = db.scalar(select(CertificateProfile).where(CertificateProfile.profile_id == data.profile_id))
        if profile is None:
            raise NotFound(f"profile '{data.profile_id}' not found")
    asset = None
    if data.asset_id:
        asset = db.scalar(select(Asset).where(Asset.asset_id == data.asset_id))
        if asset is None:
            raise NotFound(f"asset '{data.asset_id}' not found")
    values = data.model_dump(exclude={"issuer_component_id", "profile_id", "asset_id"})
    values["status"] = data.status.value
    row = Certificate(**values, issuer_pk=issuer.id, profile_pk=profile.id if profile else None,
                      asset_pk=asset.id if asset else None)
    db.add(row)
    audit.record(db, actor=actor, action="pki.certificate_registered", entity_type="certificate",
                 entity_id=f"{data.issuer_component_id}/{data.serial}",
                 details={"asset_id": data.asset_id, "status": values["status"]})
    db.commit()
    db.refresh(row)
    return row


def add_trust(db: Session, component_id: str, data: TrustCreate, actor: str) -> TrustRelationship:
    comp = get_component(db, component_id)
    row = TrustRelationship(component_pk=comp.id, **data.model_dump())
    db.add(row)
    audit.record(db, actor=actor, action="pki.trust_added", entity_type="pki_component", entity_id=component_id,
                 details={"trust_store": data.trust_store})
    db.commit()
    db.refresh(row)
    return row


def record_readiness(db: Session, component_id: str, data: ReadinessCreate, actor: str) -> PqcReadinessRecord:
    comp = get_component(db, component_id)
    row = PqcReadinessRecord(component_pk=comp.id, dimension=data.dimension.value, status=data.status.value,
                             evidence_reference=data.evidence_reference, recorded_by=actor)
    db.add(row)
    audit.record(db, actor=actor, action="pki.pqc_readiness_recorded", entity_type="pki_component",
                 entity_id=component_id,
                 details={"dimension": row.dimension, "status": row.status,
                          "evidence_reference": data.evidence_reference})
    db.commit()
    db.refresh(row)
    return row


# ----------------------------- reads -----------------------------
def component_read(db: Session, row: PkiComponent) -> PkiComponentRead:
    out = PkiComponentRead.model_validate(row)
    out.parent_component_id = _cid(db, row.parent_pk)
    return out


def profile_read(db: Session, row: CertificateProfile) -> ProfileRead:
    out = ProfileRead.model_validate(row)
    out.issuer_component_id = _cid(db, row.issuer_pk)
    return out


def certificate_read(db: Session, row: Certificate) -> CertificateRead:
    out = CertificateRead.model_validate(row)
    out.issuer_component_id = _cid(db, row.issuer_pk)
    out.asset_id = db.scalar(select(Asset.asset_id).where(Asset.id == row.asset_pk)) if row.asset_pk else None
    out.profile_id = (
        db.scalar(select(CertificateProfile.profile_id).where(CertificateProfile.id == row.profile_pk))
        if row.profile_pk else None
    )
    return out


def chain(db: Session, component: PkiComponent) -> list[str]:
    """Component ids from this CA up to its root."""
    ids, current = [], component
    for _ in range(MAX_CHAIN_DEPTH):
        ids.append(current.component_id)
        if current.parent_pk is None:
            return ids
        current = db.get(PkiComponent, current.parent_pk)
    raise PkiError("certificate chain deeper than the supported maximum (possible loop)")


# ----------------------------- assessment -----------------------------
def _latest_readiness(db: Session, comp: PkiComponent) -> dict[str, ReadinessCell]:
    cells = {d.value: ReadinessCell(status="Unknown") for d in Dimension}
    rows = db.scalars(
        select(PqcReadinessRecord).where(PqcReadinessRecord.component_pk == comp.id).order_by(PqcReadinessRecord.id)
    )
    for r in rows:  # later records overwrite earlier ones
        cells[r.dimension] = ReadinessCell(status=r.status, evidence_reference=r.evidence_reference)
    return cells


def pqc_overall(cells: dict[str, ReadinessCell]) -> str:
    """Deliberately conservative: never says 'ready' or 'quantum-safe'."""
    blocked = [d for d, c in cells.items() if c.status == "Not supported"]
    if blocked:
        return f"Blocked: {', '.join(sorted(blocked))}"
    incomplete = [d for d, c in cells.items() if c.status in ("Unknown", "Supported - untested")]
    if incomplete:
        return f"Incomplete: {len(incomplete)} of {len(cells)} dimensions lack validated evidence"
    return ("Evidence recorded for all dimensions - eligible for a PILOT proposal; "
            "independent approval and production validation still required")


def _descendants(db: Session, comp: PkiComponent) -> list[PkiComponent]:
    found, frontier = [], [comp.id]
    for _ in range(MAX_CHAIN_DEPTH):
        kids = list(db.scalars(select(PkiComponent).where(PkiComponent.parent_pk.in_(frontier)))) if frontier else []
        found += kids
        frontier = [k.id for k in kids]
    return found


def assess(db: Session, today: date | None = None) -> PkiAssessment:
    today = today or date.today()
    findings: list[Finding] = []

    def add(sev, stype, sid, rule, msg):
        findings.append(Finding(severity=sev, subject_type=stype, subject_id=sid, rule=rule, message=msg))

    components = list(db.scalars(select(PkiComponent).order_by(PkiComponent.component_id)))
    by_pk = {c.id: c for c in components}

    for c in components:
        cid = c.component_id
        if c.kind == "Root CA" and not c.offline:
            add("Medium", "pki_component", cid, "root-online", "Root CA is not offline; roots are normally kept offline.")
        if c.kind == "Root CA" and c.key_storage != "HSM":
            add("High", "pki_component", cid, "root-key-not-hsm",
                f"Root CA key storage is '{c.key_storage}', not an HSM.")
        elif c.kind != "Root CA" and c.key_storage in ("Software", "Unknown"):
            add("Medium", "pki_component", cid, "ca-key-storage",
                f"CA key storage is '{c.key_storage}'; HSM-backed keys are preferred for CAs.")
        if c.kind == "Issuing CA" and not (c.crl_published or c.ocsp_available):
            add("Medium", "pki_component", cid, "no-revocation",
                "Issuing CA publishes neither CRL nor OCSP; relying parties cannot check revocation.")
        if c.not_after < today and c.status == "Active":
            add("High", "pki_component", cid, "ca-expired", f"CA certificate expired on {c.not_after}.")
        elif 0 <= (c.not_after - today).days <= EXPIRY_HIGH_DAYS and c.status == "Active":
            add("High", "pki_component", cid, "ca-expiring", f"CA certificate expires on {c.not_after}.")
        for label, alg in (("key", c.key_algorithm), ("signature", c.signature_algorithm)):
            bits = rsa_bits(alg)
            if bits is not None and bits < 2048:
                add("High", "pki_component", cid, "weak-rsa", f"RSA {bits}-bit {label} is below 2048 bits (classically weak).")
        if quantum_vulnerable(c.key_algorithm) or quantum_vulnerable(c.signature_algorithm):
            if c.not_after.year > PLANNING_HORIZON_YEAR:
                add("Medium", "pki_component", cid, "long-lived-classical-anchor",
                    f"Classical-only CA remains valid until {c.not_after} (beyond the project planning horizon "
                    f"of {PLANNING_HORIZON_YEAR}); plan replacement or a PQC successor hierarchy.")
            else:
                add("Info", "pki_component", cid, "classical-algorithm",
                    "Uses quantum-vulnerable public-key algorithms; include in migration planning.")
        parent = by_pk.get(c.parent_pk) if c.parent_pk else None
        if parent and c.not_after > parent.not_after:
            add("High", "pki_component", cid, "outlives-issuer",
                f"CA validity ({c.not_after}) extends beyond its parent {parent.component_id} ({parent.not_after}).")

    certs = list(db.scalars(select(Certificate)))
    assets = {a.id: a.asset_id for a in db.scalars(select(Asset))}
    for cert in certs:
        issuer = by_pk[cert.issuer_pk]
        cid = f"{issuer.component_id}/{cert.serial}"
        link = f" (asset {assets[cert.asset_pk]})" if cert.asset_pk else ""
        if cert.status == "Active":
            days = (cert.not_after - today).days
            if days < 0:
                add("High", "certificate", cid, "cert-expired", f"Certificate expired {-days} days ago{link}.")
            elif days <= EXPIRY_HIGH_DAYS:
                add("High", "certificate", cid, "cert-expiring", f"Certificate expires in {days} days{link}.")
            elif days <= EXPIRY_MEDIUM_DAYS:
                add("Medium", "certificate", cid, "cert-expiring", f"Certificate expires in {days} days{link}.")
            if issuer.status == "Retired":
                add("Medium", "certificate", cid, "retired-issuer", f"Active certificate from retired CA {issuer.component_id}{link}.")
        elif cert.asset_pk:
            add("Medium", "certificate", cid, "revoked-linked",
                f"Revoked certificate is still recorded as a dependency of asset {assets[cert.asset_pk]}; confirm replacement.")
        if cert.not_after > issuer.not_after:
            add("High", "certificate", cid, "outlives-issuer",
                f"Certificate validity ({cert.not_after}) extends beyond issuer {issuer.component_id} ({issuer.not_after}).")
        bits = rsa_bits(cert.key_algorithm)
        if bits is not None and bits < 2048:
            add("High", "certificate", cid, "weak-rsa", f"RSA {bits}-bit key is below 2048 bits{link}.")

    results = []
    for c in components:
        cells = _latest_readiness(db, c)
        issued = db.scalars(select(Certificate).where(Certificate.issuer_pk == c.id)).all()
        kids = _descendants(db, c)
        kid_pks = [k.id for k in kids]
        dep_certs = list(issued)
        if kid_pks:
            dep_certs += db.scalars(select(Certificate).where(Certificate.issuer_pk.in_(kid_pks))).all()
        results.append(ComponentAssessment(
            component_id=c.component_id, name=c.name, kind=c.kind, chain=chain(db, c),
            pqc_readiness=cells, pqc_overall=pqc_overall(cells),
            certificates_issued=len(issued),
            dependent_assets=sorted({assets[x.asset_pk] for x in dep_certs if x.asset_pk}),
            descendant_components=len(kids),
        ))

    order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    findings.sort(key=lambda f: (order[f.severity], f.subject_id, f.rule))
    summary = {s: 0 for s in order}
    for f in findings:
        summary[f.severity] += 1
    return PkiAssessment(
        generated_on=today, summary=summary, findings=findings, components=results,
        notes=[
            "Rules and thresholds are project-defined prioritisation aids, not NIST or compliance requirements.",
            "PQC readiness is never inferred: each of six dimensions needs recorded evidence per CA.",
            "Issuing a PQC certificate does not by itself create a working hybrid PKI; trust-chain, "
            "client/server and HSM support must each be validated.",
            f"Planning horizon for long-lived classical anchors is the project assumption {PLANNING_HORIZON_YEAR}.",
        ],
    )


def counts(db: Session) -> dict[str, int]:
    return {
        "components": db.scalar(select(func.count(PkiComponent.id))) or 0,
        "certificates": db.scalar(select(func.count(Certificate.id))) or 0,
    }
