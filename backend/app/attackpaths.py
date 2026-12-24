"""Attack Path Intelligence: a graph of assets, services, findings and identities, and the likeliest paths through it.

Everything in the graph is derived from stored records (scan results, findings, identities, permissions and asset links
that an operator entered with a written basis). Nothing is guessed, and every edge carries the evidence it rests on.

Edge status
  verified   the relationship was directly observed or demonstrated (scan observation, a finding marked verified,
             an operator-verified permission or link)
  potential  inferred or merely declared (a finding that is only suspected, an unverified permission or link)

Path scoring (documented here so results can be explained in an interview or a report):
  cost       Dijkstra weight. Easier steps are cheaper (severity for footholds, access level for permissions);
             `potential` edges cost 1.5x. The cheapest path to each asset is reported.
  likelihood product over edges of: 1.0 if verified else 0.5; finding edges also x confidence/100 x severity factor.
  risk       10 x (asset criticality / 5) x likelihood, rounded to one decimal. A path is "verified" only if every edge is.
A path must contain at least one weakness edge (foothold, disclosure, credential leak, permission or link): an exposed
service alone is not an attack path.
"""
import heapq
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Asset, AssetLink, Evidence, Finding, Identity, Permission, Service

VERIFIED_SOURCES = {"scan", "sample"}
SEV_FACTOR = {"critical": 1.0, "high": 0.9, "medium": 0.7, "low": 0.4, "info": 0.2}
FOOTHOLD_COST = {"critical": 1.0, "high": 2.0, "medium": 3.5, "low": 6.0, "info": 8.0}
PERM_COST = {"admin": 1.0, "write": 2.0, "read": 3.0}
POTENTIAL_PENALTY = 1.5
ENTRY = "attacker"
STRUCTURAL = {"runs_on"}


def _ev(kind: str, text: str, ref: str = "") -> dict:
    return {"kind": kind, "text": text[:400], "ref": ref}


def build_graph(db: Session, ws_id: int) -> dict:
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.workspace_id == ws_id))}
    services = list(db.scalars(select(Service).where(Service.asset_id.in_(list(assets) or [0]))))
    findings = list(db.scalars(select(Finding).where(Finding.workspace_id == ws_id, Finding.status == "open",
                                                     Finding.path_role != "none")))
    ev_by_finding: dict[int, list[Evidence]] = defaultdict(list)
    if findings:
        for e in db.scalars(select(Evidence).where(Evidence.finding_id.in_([f.id for f in findings])).order_by(Evidence.id)):
            ev_by_finding[e.finding_id].append(e)
    identities = {i.id: i for i in db.scalars(select(Identity).where(Identity.workspace_id == ws_id))}
    perms = list(db.scalars(select(Permission).where(Permission.identity_id.in_(list(identities) or [0]))))
    links = list(db.scalars(select(AssetLink).where(AssetLink.workspace_id == ws_id)))

    nodes: dict[str, dict] = {ENTRY: {"id": ENTRY, "type": "entry", "label": "Attacker (network)", "data": {}}}
    edges: list[dict] = []

    def edge(src, dst, kind, label, verified, cost, likelihood, evidence):
        if not evidence:
            raise ValueError("every relationship must carry evidence")
        edges.append({"id": f"e{len(edges) + 1}", "source": src, "target": dst, "kind": kind, "label": label,
                      "status": "verified" if verified else "potential", "cost": cost, "likelihood": round(likelihood, 3),
                      "evidence": evidence, "structural": kind in STRUCTURAL})

    for a in assets.values():
        nodes[f"asset:{a.id}"] = {"id": f"asset:{a.id}", "type": "asset", "label": a.hostname or a.value,
                                  "data": {"value": a.value, "criticality": a.criticality, "category": a.category, "source": a.source}}
    svc_by_asset: dict[int, list[Service]] = defaultdict(list)
    for sv in services:
        svc_by_asset[sv.asset_id].append(sv)
        a = assets[sv.asset_id]
        nid = f"service:{sv.id}"
        nodes[nid] = {"id": nid, "type": "service", "label": f"{sv.name}/{sv.port}", "data": {"asset": a.value, "banner": sv.banner[:100]}}
        ok = sv.source in VERIFIED_SOURCES
        e = [_ev("observation", f"{sv.name}/{sv.port} on {a.value} (source: {sv.source})")]
        edge(ENTRY, nid, "reaches", "reachable", ok, 1.0, 1.0 if ok else 0.5, e)
        edge(nid, f"asset:{a.id}", "runs_on", "runs on", True, 0.0, 1.0, e)

    ident_leak: dict[int, list[Identity]] = defaultdict(list)
    for i in identities.values():
        nodes[f"identity:{i.id}"] = {"id": f"identity:{i.id}", "type": "identity", "label": i.name, "data": {"kind": i.kind}}
        if i.exposed_via_finding_id:
            ident_leak[i.exposed_via_finding_id].append(i)

    for f in findings:
        if f.service_id is None or f.asset_id not in assets:
            continue                                   # no observed service: cannot be reached from the entry point
        nid = f"finding:{f.id}"
        nodes[nid] = {"id": nid, "type": "finding", "label": f.title, "data": {"severity": f.severity, "confidence": f.confidence,
                                                                               "verified": f.verified, "rule": f.rule_id}}
        evid = [_ev(e.kind, e.title, f"evidence:{e.id}") for e in ev_by_finding[f.id][:3]] or \
               [_ev("finding", f"{f.title} ({f.description[:200]})", f"finding:{f.id}")]
        base = (1.0 if f.verified else 0.5)
        edge(f"service:{f.service_id}", nid, "exposes", "exposes", f.verified, 0.5, base * f.confidence / 100, evid)
        if f.path_role == "foothold":
            edge(nid, f"asset:{f.asset_id}", "grants_foothold", "foothold", f.verified, FOOTHOLD_COST[f.severity],
                 base * SEV_FACTOR[f.severity], evid)
        elif ident_leak.get(f.id):
            for i in ident_leak[f.id]:
                edge(nid, f"identity:{i.id}", "leaks_credentials_of", "leaks credentials of", f.verified, 1.0, base,
                     [_ev("note", i.exposure_note or f"{f.title} exposes credentials of {i.name}", f"identity:{i.id}")] + evid[:1])
        else:
            edge(nid, f"asset:{f.asset_id}", "discloses_info_about", "discloses information about", f.verified, 5.0, base * 0.3, evid)

    for p in perms:
        if p.asset_id in assets:
            edge(f"identity:{p.identity_id}", f"asset:{p.asset_id}", f"can_access:{p.level}", f"can {p.level}", p.verified,
                 PERM_COST.get(p.level, 3.0), 1.0 if p.verified else 0.5, [_ev("permission", p.note, f"permission:{p.id}")])
    for l in links:
        if l.src_asset_id in assets and l.dst_asset_id in assets:
            ev = [_ev("link", l.note, f"link:{l.id}")]
            cost = 2.0 if l.kind == "trust" else 3.0
            lk = 1.0 if l.verified else 0.5
            edge(f"asset:{l.src_asset_id}", f"asset:{l.dst_asset_id}", l.kind, l.kind.replace("_", " "), l.verified, cost, lk, ev)
            for sv in svc_by_asset.get(l.dst_asset_id, []):
                edge(f"asset:{l.src_asset_id}", f"service:{sv.id}", "pivot_reaches", "can reach", l.verified, 1.5, lk, ev)
    return {"nodes": nodes, "edges": edges}


def _dijkstra(adj, start_edge):
    """Cheapest-path tree when the attacker's first step is `start_edge`."""
    def w(e):
        return e["cost"] * (1.0 if e["status"] == "verified" else POTENTIAL_PENALTY)
    first = start_edge["target"]
    dist, prev = {first: w(start_edge)}, {first: (ENTRY, start_edge)}
    heap = [(dist[first], first)]
    while heap:
        d, u = heapq.heappop(heap)
        if d > dist.get(u, float("inf")):
            continue
        for e in adj[u]:
            nd = d + w(e)
            if nd < dist.get(e["target"], float("inf")) and e["target"] != ENTRY:
                dist[e["target"]], prev[e["target"]] = nd, (u, e)
                heapq.heappush(heap, (nd, e["target"]))
    return prev


def find_paths(graph: dict, *, limit: int = 10, min_criticality: int = 1, per_target: int = 3) -> list[dict]:
    """For every asset: the cheapest weakness-bearing path through each distinct entry service (best `per_target` kept),
    ranked by risk."""
    nodes, edges = graph["nodes"], graph["edges"]
    adj: dict[str, list[dict]] = defaultdict(list)
    for e in edges:
        if not e["structural"]:
            adj[e["source"]].append(e)
    WEAK = {"grants_foothold", "leaks_credentials_of", "discloses_info_about", "trust", "network_reach"}
    by_target: dict[str, dict[tuple, dict]] = defaultdict(dict)
    for entry_edge in adj[ENTRY]:
        prev = _dijkstra(adj, entry_edge)
        for nid, n in nodes.items():
            if n["type"] != "asset" or nid not in prev or n["data"]["criticality"] < min_criticality:
                continue
            chain, cur = [], nid
            while cur != ENTRY:
                u, e = prev[cur]
                chain.append(e)
                cur = u
            chain.reverse()
            if not any(e["kind"] in WEAK or e["kind"].startswith("can_access") for e in chain):
                continue
            likelihood = 1.0
            for e in chain:
                likelihood *= e["likelihood"]
            risk = round(min(10.0, 10 * n["data"]["criticality"] / 5 * likelihood), 1)
            key = tuple(e["id"] for e in chain)
            by_target[nid][key] = {
                "target": nid, "target_label": n["label"], "criticality": n["data"]["criticality"], "risk": risk,
                "status": "verified" if all(e["status"] == "verified" for e in chain) else "potential",
                "likelihood": round(likelihood, 3), "length": len(chain),
                "steps": [{"edge": e["id"], "from": nodes[e["source"]]["label"], "to": nodes[e["target"]]["label"], "kind": e["kind"],
                           "label": e["label"], "status": e["status"], "evidence": e["evidence"]} for e in chain],
                "edge_ids": list(key)}
    paths = []
    for cand in by_target.values():
        paths += sorted(cand.values(), key=lambda p: (-p["risk"], p["length"]))[:per_target]
    paths.sort(key=lambda p: (-p["risk"], p["length"]))
    return paths[:limit]


def analyse(db: Session, ws_id: int, *, limit: int = 10, min_criticality: int = 1) -> dict:
    g = build_graph(db, ws_id)
    paths = find_paths(g, limit=limit, min_criticality=min_criticality)
    on_path = {eid for p in paths for eid in p["edge_ids"]}
    return {"nodes": list(g["nodes"].values()),
            "edges": [{**e, "on_path": e["id"] in on_path} for e in g["edges"]],
            "paths": paths,
            "stats": {"nodes": len(g["nodes"]), "edges": len(g["edges"]), "paths": len(paths),
                      "verified_paths": sum(p["status"] == "verified" for p in paths)}}
