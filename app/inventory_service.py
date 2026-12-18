"""Inventory business logic: registration, search/filter, and safe CSV import."""
import csv
import hashlib
import io

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit_service as audit
from app.models import Asset
from app.schemas import AssetCreate, ImportResult, RowError

MAX_CSV_BYTES = 1_000_000  # 1 MB
MAX_CSV_ROWS = 5_000

ALLOWED_COLUMNS = set(AssetCreate.model_fields)
REQUIRED_COLUMNS = {name for name, f in AssetCreate.model_fields.items() if f.is_required()}


class DuplicateAssetError(Exception):
    pass


class CsvFormatError(Exception):
    """The file as a whole is unacceptable (size, encoding, header)."""


def create_asset(db: Session, data: AssetCreate, actor: str) -> Asset:
    if db.scalar(select(Asset.id).where(Asset.asset_id == data.asset_id)) is not None:
        raise DuplicateAssetError(data.asset_id)
    asset = Asset(**data.model_dump(mode="python", exclude_none=False))
    # Enums are stored by value
    asset.environment = data.environment.value
    asset.business_criticality = data.business_criticality.value if data.business_criticality else None
    db.add(asset)
    audit.record(db, actor=actor, action="asset.created", entity_type="asset", entity_id=data.asset_id,
                 details={"application": data.application, "environment": data.environment.value})
    try:
        db.commit()
    except IntegrityError as exc:  # race on unique asset_id
        db.rollback()
        raise DuplicateAssetError(data.asset_id) from exc
    db.refresh(asset)
    return asset


def get_asset(db: Session, asset_id: str) -> Asset | None:
    return db.scalar(select(Asset).where(Asset.asset_id == asset_id))


def list_assets(
    db: Session,
    *,
    environment: str | None = None,
    owner: str | None = None,
    business_unit: str | None = None,
    protocol: str | None = None,
    key_establishment: str | None = None,
    signature_algorithm: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[Asset]:
    """All filters are bound parameters (no string-built SQL)."""
    stmt = select(Asset).order_by(Asset.asset_id)
    for column, value in (
        (Asset.environment, environment),
        (Asset.owner, owner),
        (Asset.business_unit, business_unit),
        (Asset.protocol, protocol),
        (Asset.key_establishment, key_establishment),
        (Asset.signature_algorithm, signature_algorithm),
    ):
        if value:
            stmt = stmt.where(column == value)
    if q:
        stmt = stmt.where(
            Asset.application.contains(q, autoescape=True) | Asset.asset_id.contains(q, autoescape=True)
        )
    return list(db.scalars(stmt.limit(limit).offset(offset)))


def import_csv(db: Session, raw: bytes, actor: str) -> ImportResult:
    """Audited wrapper: every import attempt (accepted or rejected) leaves an audit event."""
    digest = hashlib.sha256(raw).hexdigest()
    try:
        result = _import_csv(db, raw, actor, digest)
    except CsvFormatError as exc:
        audit.record(db, actor=actor, action="csv.import_rejected", entity_type="csv_import",
                     entity_id=digest[:16], details={"file_sha256": digest, "reason": str(exc)})
        db.commit()
        raise
    if result.errors:
        audit.record(db, actor=actor, action="csv.import_rejected", entity_type="csv_import",
                     entity_id=digest[:16],
                     details={"file_sha256": digest, "row_errors": len(result.errors)})
        db.commit()
    return result


def _import_csv(db: Session, raw: bytes, actor: str, digest: str) -> ImportResult:
    """Validate every row first; import all rows or none (atomic).

    Returns row-level errors instead of partially importing, so a bad file never leaves
    the inventory half-updated.
    """
    if len(raw) > MAX_CSV_BYTES:
        raise CsvFormatError(f"file exceeds {MAX_CSV_BYTES} bytes")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise CsvFormatError("file must be UTF-8 encoded") from exc

    reader = csv.DictReader(io.StringIO(text))
    header = set(reader.fieldnames or [])
    if missing := REQUIRED_COLUMNS - header:
        raise CsvFormatError(f"missing required columns: {sorted(missing)}")
    if unknown := header - ALLOWED_COLUMNS:
        raise CsvFormatError(f"unknown columns: {sorted(unknown)}")

    valid: list[AssetCreate] = []
    errors: list[RowError] = []
    seen: set[str] = set()
    existing = set(db.scalars(select(Asset.asset_id)))

    for line_no, row in enumerate(reader, start=2):  # header is line 1
        if line_no - 1 > MAX_CSV_ROWS:
            raise CsvFormatError(f"more than {MAX_CSV_ROWS} rows")
        if None in row:  # more cells than header columns
            errors.append(RowError(row=line_no, errors=["too many columns"]))
            continue
        cleaned = {k: (v.strip() if isinstance(v, str) else v) for k, v in row.items()}
        cleaned = {k: v for k, v in cleaned.items() if v not in ("", None)}
        try:
            item = AssetCreate.model_validate(cleaned)
        except ValidationError as exc:
            errors.append(
                RowError(row=line_no, errors=[f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()])
            )
            continue
        if item.asset_id in existing or item.asset_id in seen:
            errors.append(RowError(row=line_no, errors=[f"duplicate asset_id {item.asset_id}"]))
            continue
        seen.add(item.asset_id)
        valid.append(item)

    if errors:
        return ImportResult(imported=0, errors=errors)

    for item in valid:
        asset = Asset(**item.model_dump(mode="python"))
        asset.environment = item.environment.value
        asset.business_criticality = item.business_criticality.value if item.business_criticality else None
        db.add(asset)
    audit.record(db, actor=actor, action="csv.imported", entity_type="csv_import", entity_id=digest[:16],
                 details={"file_sha256": digest, "imported": len(valid),
                          "asset_ids": [v.asset_id for v in valid]})
    db.commit()
    return ImportResult(imported=len(valid), errors=[])
