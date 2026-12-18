"""Structured application dependency graph (replaces free-text dependencies for impact analysis).

Edge A -> B means "A depends on B": a change to B (for example its certificate algorithm or TLS configuration) can
affect A. Impact of changing X = every asset that transitively depends on X.

Limits: edges are entered by people (no discovery); an edge says nothing about HOW a dependency uses cryptography;
dependencies on systems outside the inventory cannot be represented except by registering them as assets
(use kind 'third-party' for endpoints the bank does not control).
"""
from collections import deque

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit_service as audit
from app.models import Asset, AssetDependency

KINDS = ("calls", "authenticates-with", "trusts", "stores-data-in", "third-party")
MAX_EDGES = 5000
MAX_RESULT_NODES = 1000


class DependencyError(Exception):
    pass


class NotFound(DependencyError):
    pass


def _asset(db: Session, asset_id: str) -> Asset:
    asset = db.scalar(select(Asset).where(Asset.asset_id == asset_id))
    if asset is None:
        raise NotFound(f"asset '{asset_id}' not found")
    return asset


def add_edge(db: Session, asset_id: str, depends_on: str, kind: str, note: str | None, actor: str) -> AssetDependency:
    if kind not in KINDS:
        raise DependencyError(f"kind must be one of {KINDS}")
    src, dst = _asset(db, asset_id), _asset(db, depends_on)
    if src.id == dst.id:
        raise DependencyError("an asset cannot depend on itself")
    if db.scalar(select(AssetDependency.id).where(AssetDependency.from_pk == src.id, AssetDependency.to_pk == dst.id,
                                                  AssetDependency.kind == kind)):
        raise DependencyError("this dependency is already recorded")
    if len(db.scalars(select(AssetDependency.id)).all()) >= MAX_EDGES:
        raise DependencyError(f"dependency limit of {MAX_EDGES} edges reached")
    edge = AssetDependency(from_pk=src.id, to_pk=dst.id, kind=kind, note=note, created_by=actor)
    db.add(edge)
    audit.record(db, actor=actor, action="dependency.added", entity_type="asset", entity_id=asset_id,
                 details={"depends_on": depends_on, "kind": kind})
    db.commit()
    db.refresh(edge)
    return edge


def remove_edge(db: Session, asset_id: str, depends_on: str, kind: str, actor: str) -> None:
    src, dst = _asset(db, asset_id), _asset(db, depends_on)
    edge = db.scalar(select(AssetDependency).where(AssetDependency.from_pk == src.id, AssetDependency.to_pk == dst.id,
                                                   AssetDependency.kind == kind))
    if edge is None:
        raise NotFound("dependency not found")
    db.delete(edge)
    audit.record(db, actor=actor, action="dependency.removed", entity_type="asset", entity_id=asset_id,
                 details={"depends_on": depends_on, "kind": kind})
    db.commit()


def _load(db: Session) -> tuple[dict[int, str], list[tuple[str, str, str]]]:
    ids = {a.id: a.asset_id for a in db.scalars(select(Asset))}
    edges = [(ids[e.from_pk], ids[e.to_pk], e.kind) for e in db.scalars(select(AssetDependency).order_by(AssetDependency.id))]
    return ids, edges


def direct(db: Session, asset_id: str) -> dict:
    _asset(db, asset_id)
    _, edges = _load(db)
    return {"asset_id": asset_id,
            "depends_on": [{"asset_id": b, "kind": k} for a, b, k in edges if a == asset_id],
            "depended_on_by": [{"asset_id": a, "kind": k} for a, b, k in edges if b == asset_id]}


def _walk(start: str, adjacency: dict[str, list[str]]) -> list[dict]:
    """Breadth-first reachability with depth and the path back to `start`."""
    seen = {start: (0, None)}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        for nxt in sorted(adjacency.get(node, [])):
            if nxt not in seen and len(seen) <= MAX_RESULT_NODES:
                seen[nxt] = (seen[node][0] + 1, node)
                queue.append(nxt)
    out = []
    for node, (depth, parent) in seen.items():
        if node == start:
            continue
        path, cur = [node], parent
        while cur is not None:
            path.append(cur)
            cur = seen[cur][1]
        out.append({"asset_id": node, "depth": depth, "path": path})
    return sorted(out, key=lambda x: (x["depth"], x["asset_id"]))


def impact(db: Session, asset_id: str) -> dict:
    """Who is affected if `asset_id` changes (transitive dependents), and what it relies on (transitive dependencies)."""
    _asset(db, asset_id)
    ids, edges = _load(db)
    rev: dict[str, list[str]] = {}
    fwd: dict[str, list[str]] = {}
    for a, b, _ in edges:
        rev.setdefault(b, []).append(a)
        fwd.setdefault(a, []).append(b)
    third_party = {b for _, b, k in edges if k == "third-party"}
    dependents = _walk(asset_id, rev)
    dependencies = _walk(asset_id, fwd)
    return {
        "asset_id": asset_id,
        "meaning": "dependents = assets that may be affected by a change to this asset; "
                   "dependencies = assets this asset relies on (a change there may affect it)",
        "dependents": dependents, "dependencies": dependencies,
        "third_party_dependencies": sorted(d["asset_id"] for d in dependencies if d["asset_id"] in third_party),
        "truncated": len(dependents) >= MAX_RESULT_NODES or len(dependencies) >= MAX_RESULT_NODES,
        "note": "Only recorded edges are considered; unrecorded dependencies are invisible to this analysis.",
    }


def dependent_count(db: Session) -> dict[str, int]:
    """Transitive dependents per asset (for dashboards)."""
    ids, edges = _load(db)
    rev: dict[str, list[str]] = {}
    for a, b, _ in edges:
        rev.setdefault(b, []).append(a)
    return {name: len(_walk(name, rev)) for name in ids.values()}


def cycles(edges: list[tuple[str, str, str]]) -> list[list[str]]:
    """Strongly connected components with more than one asset (mutual or circular dependencies), iterative Kosaraju."""
    graph: dict[str, list[str]] = {}
    rgraph: dict[str, list[str]] = {}
    nodes: set[str] = set()
    for a, b, _ in edges:
        graph.setdefault(a, []).append(b)
        rgraph.setdefault(b, []).append(a)
        nodes |= {a, b}
    order, seen = [], set()
    for root in sorted(nodes):
        if root in seen:
            continue
        stack = [(root, iter(sorted(graph.get(root, []))))]
        seen.add(root)
        while stack:
            node, it = stack[-1]
            for nxt in it:
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append((nxt, iter(sorted(graph.get(nxt, [])))))
                    break
            else:
                order.append(node)
                stack.pop()
    comps, assigned = [], set()
    for root in reversed(order):
        if root in assigned:
            continue
        comp, stack = [], [root]
        assigned.add(root)
        while stack:
            node = stack.pop()
            comp.append(node)
            for nxt in rgraph.get(node, []):
                if nxt not in assigned:
                    assigned.add(nxt)
                    stack.append(nxt)
        if len(comp) > 1:
            comps.append(sorted(comp))
    return sorted(comps)


def graph(db: Session) -> dict:
    ids, edges = _load(db)
    counts = dependent_count(db)
    return {
        "nodes": sorted(ids.values()),
        "edges": [{"from": a, "depends_on": b, "kind": k} for a, b, k in edges],
        "circular_dependencies": cycles(edges),
        "most_depended_on": sorted(({"asset_id": n, "transitive_dependents": c} for n, c in counts.items() if c),
                                   key=lambda x: (-x["transitive_dependents"], x["asset_id"]))[:5],
        "note": "Edge 'A depends_on B' means a change to B can affect A.",
    }


def mermaid(db: Session) -> str:
    ids, edges = _load(db)
    names = {name: f"n{i}" for i, name in enumerate(sorted({n for a, b, _ in edges for n in (a, b)}))}
    lines = ["flowchart LR"]
    lines += [f'  {nid}["{name}"]' for name, nid in names.items()]
    lines += [f"  {names[a]} -->|{k}| {names[b]}" for a, b, k in edges]
    return "\n".join(lines)
