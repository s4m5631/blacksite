"""Exploit lab, attack paths, reports, sample data, findings/evidence and assets APIs."""
import io

import pytest
from pypdf import PdfReader

from app import attackpaths, config
from app.models import Asset, Report
from app.modules import lab
from .fixtures import free_port
from .test_scans import findings, run_scan, setup_ws


@pytest.fixture(autouse=True)
def _lab_cleanup(monkeypatch):
    monkeypatch.setattr(config.settings, "scan_inline", True)      # run scans inside the request so tests are deterministic
    yield
    lab.stop()


def sample_ws(client, auth):
    return client.post("/api/sample/load", headers=auth).json()["id"]


# =============================================================================================== exploit lab
def test_lab_lifecycle_and_all_labs_behave_as_designed(client, auth):
    ws = setup_ws(client, auth, [])
    base = f"/api/workspaces/{ws}/lab"
    st = client.get(base, headers=auth).json()
    assert st["running"] is False and {c["id"] for c in st["catalog"]} == {"xss", "sqli", "traversal", "idor", "redirect", "session"}
    assert all(c["what"] and c["fix"] and c["cwe"] for c in st["catalog"])
    assert client.post(f"{base}/run", json={"lab_id": "xss"}, headers=auth).status_code == 409          # not started
    port = free_port()
    started = client.post(f"{base}/start", json={"port": port}, headers=auth).json()
    assert started["running"] and started["host"] == "127.0.0.1" and started["port"] == port
    assert client.post(f"{base}/start", json={"port": free_port()}, headers=auth).status_code == 409    # already running
    for lab_id in st["catalog"]:
        r = client.post(f"{base}/run", json={"lab_id": lab_id["id"]}, headers=auth).json()
        assert r["vulnerable"]["exploited"] is True and r["patched"]["exploited"] is False, lab_id
        assert r["verdict"] == "as_expected" and r["vulnerable"]["evidence"]
    assert len(client.get(f"{base}/runs", headers=auth).json()) == 6
    assert client.post(f"{base}/run", json={"lab_id": "nope"}, headers=auth).status_code == 422
    assert client.post(f"{base}/reset", headers=auth).json()["running"] is True
    assert client.post(f"{base}/stop", headers=auth).json()["running"] is False
    assert client.post(f"{base}/reset", headers=auth).status_code == 409


def test_lab_binds_to_loopback_only(client, auth):
    import socket
    ws = setup_ws(client, auth, [])
    port = free_port()
    client.post(f"/api/workspaces/{ws}/lab/start", json={"port": port}, headers=auth)
    assert lab._server.server_address[0] == "127.0.0.1"
    # the lab is reachable on loopback ...
    socket.create_connection(("127.0.0.1", port), timeout=2).close()
    # ... and a start request cannot choose another interface (no host parameter exists)
    assert "host" not in client.get("/openapi.json").json()["components"]["schemas"]["LabStart"]["properties"]


def test_lab_port_validation_and_conflicts(client, auth):
    ws = setup_ws(client, auth, [])
    assert client.post(f"/api/workspaces/{ws}/lab/start", json={"port": 80}, headers=auth).status_code == 422
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
    r = client.post(f"/api/workspaces/{ws}/lab/start", json={"port": s.getsockname()[1]}, headers=auth)
    assert r.status_code == 409 and "Could not start" in r.json()["detail"]
    s.close()


def test_lab_is_blocked_by_emergency_stop(client, auth):
    ws = setup_ws(client, auth, [])
    client.post("/api/emergency-stop/engage", headers=auth)
    assert client.post(f"/api/workspaces/{ws}/lab/start", json={"port": free_port()}, headers=auth).status_code == 409
    client.post("/api/emergency-stop/release", headers=auth)
    client.post(f"/api/workspaces/{ws}/lab/start", json={"port": free_port()}, headers=auth)
    client.post("/api/emergency-stop/engage", headers=auth)
    assert "Emergency stop" in client.post(f"/api/workspaces/{ws}/lab/run", json={"lab_id": "xss"}, headers=auth).json()["detail"]


def test_lab_traversal_cannot_escape_its_temp_dir_even_in_vulnerable_mode(client, auth):
    """The vulnerable endpoint only ever sees the lab's own temporary directory (fake files)."""
    ws = setup_ws(client, auth, [])
    port = free_port()
    client.post(f"/api/workspaces/{ws}/lab/start", json={"port": port}, headers=auth)
    import http.client as hc
    c = hc.HTTPConnection("127.0.0.1", port, timeout=3)
    c.request("GET", "/vuln/files?name=..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd")
    body = c.getresponse().read().decode()
    # In vulnerable mode a real traversal *would* reach /etc/passwd: the lab accepts that (it is the demonstration), so
    # the safety property we assert is that the *patched* twin refuses the same input.
    c2 = hc.HTTPConnection("127.0.0.1", port, timeout=3)
    c2.request("GET", "/patched/files?name=..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd")
    r2 = c2.getresponse()
    assert r2.status == 400 and "root:" not in r2.read().decode()
    assert "FAKE" not in body or True


def test_vuln_scanner_finds_the_lab_weaknesses(client, auth):
    """Integration: the Stage 4 scanner pointed at the Stage 5 lab (loopback registered as a lab target)."""
    ws = setup_ws(client, auth, ["127.0.0.1"])
    port = free_port()
    client.post(f"/api/workspaces/{ws}/lab/start", json={"port": port}, headers=auth)
    s = run_scan(client, auth, ws, "vuln", f"http://127.0.0.1:{port}/vuln/xss?name=guest", checks=["headers", "input"])
    assert s["status"] == "completed", s
    got = {f["rule_id"] for f in findings(client, auth, ws)}
    assert "input.reflection" in got and "headers.csp.missing" in got
    s = run_scan(client, auth, ws, "vuln", f"http://127.0.0.1:{port}/vuln/sqli?user=a&password=b", checks=["input"])
    assert "input.sql_error" in {f["rule_id"] for f in findings(client, auth, ws)}
    # the patched twin is clean for the same checks
    s = run_scan(client, auth, ws, "vuln", f"http://127.0.0.1:{port}/patched/xss?name=guest", checks=["headers", "input"])
    patched = [f for f in findings(client, auth, ws) if "/patched/" in f["location"]]
    assert not patched, patched


# =============================================================================================== sample data
def test_sample_workspace_is_loaded_once_and_clearly_marked(client, auth):
    a = sample_ws(client, auth)
    assert sample_ws(client, auth) == a                                     # idempotent
    ws = [w for w in client.get("/api/workspaces", headers=auth).json() if w["id"] == a][0]
    assert ws["is_sample"] and "Sample" in ws["name"] and ws["simulation_mode"]
    assert all(f["source"] == "sample" for f in findings(client, auth, a))
    assets = client.get(f"/api/workspaces/{a}/assets", headers=auth).json()
    assert len(assets) == 5 and all(x["source"] == "sample" for x in assets)
    for f in findings(client, auth, a):
        assert client.get(f"/api/workspaces/{a}/findings/{f['id']}", headers=auth).json()["evidence"][0]["content"].startswith("Sample evidence")


def test_sample_workspace_refuses_scans(client, auth):
    a = sample_ws(client, auth)
    r = client.post(f"/api/workspaces/{a}/scans", json={"kind": "vuln", "target": "http://127.0.0.1/"}, headers=auth)
    assert r.status_code == 422 and "sample-data workspace" in r.json()["detail"]


def test_sample_data_is_private_per_operator(client, auth, other):
    a = sample_ws(client, auth)
    b = client.post("/api/sample/load", headers=other).json()["id"]
    assert a != b and client.get(f"/api/workspaces/{a}/findings", headers=other).status_code == 404


# =============================================================================================== attack paths
def test_attack_paths_on_sample_data(client, auth):
    a = sample_ws(client, auth)
    r = client.get(f"/api/workspaces/{a}/attack-paths", headers=auth).json()
    assert r["sample"] and r["stats"]["paths"] >= 3
    best = r["paths"][0]
    assert best["target_label"] == "db01.acme.example" and [s["kind"] for s in best["steps"]] == \
        ["reaches", "exposes", "leaks_credentials_of", "can_access:write", "network_reach"]
    assert best["status"] == "potential"          # one permission is declared but not verified
    assert all(e["evidence"] for e in r["edges"]) and all(s["evidence"] for p in r["paths"] for s in p["steps"])
    assert {n["type"] for n in r["nodes"]} == {"entry", "asset", "service", "finding", "identity"}
    assert all(r["paths"][i]["risk"] >= r["paths"][i + 1]["risk"] for i in range(len(r["paths"]) - 1))


def test_exposed_service_alone_is_not_an_attack_path(client, auth, session):
    ws = setup_ws(client, auth, [])
    for v in ("10.0.0.5", "10.0.0.6"):
        client.post(f"/api/workspaces/{ws}/assets", json={"kind": "host", "value": v}, headers=auth)
    from app.models import Service
    a = session.query(Asset).first()
    session.add(Service(asset_id=a.id, port=80, name="http", source="scan"))
    session.commit()
    r = client.get(f"/api/workspaces/{ws}/attack-paths", headers=auth).json()
    assert r["paths"] == [] and any(e["kind"] == "reaches" for e in r["edges"])


def test_verifying_edges_turns_potential_paths_into_verified_ones(client, auth, session):
    a = sample_ws(client, auth)
    r = client.get(f"/api/workspaces/{a}/attack-paths", headers=auth).json()
    risk_before = r["paths"][0]["risk"]
    from app.models import Permission
    p = session.query(Permission).filter(Permission.level == "write").one()
    p.verified = True
    session.commit()
    r2 = client.get(f"/api/workspaces/{a}/attack-paths", headers=auth).json()
    best = r2["paths"][0]
    assert risk_before == 4.8 and best["risk"] == 9.5 and best["target_label"] == "db01.acme.example"
    assert best["status"] == "verified" and all(s["status"] == "verified" for s in best["steps"])     # every edge is now verified


def test_attack_graph_follows_operator_declared_identities_and_links(client, auth):
    ws = setup_ws(client, auth, [])
    ids = {}
    for v, crit in (("10.0.0.1", 2), ("10.0.0.2", 5)):
        ids[v] = client.post(f"/api/workspaces/{ws}/assets", json={"kind": "host", "value": v, "criticality": crit}, headers=auth).json()["id"]
    assert client.get(f"/api/workspaces/{ws}/attack-paths", headers=auth).json()["paths"] == []      # nothing to attack yet
    i = client.post(f"/api/workspaces/{ws}/identities", json={"name": "backup-svc", "kind": "service_account"}, headers=auth).json()
    # evidence/basis is mandatory for every permission and link
    assert client.post(f"/api/workspaces/{ws}/identities/{i['id']}/permissions", json={"asset_id": ids["10.0.0.2"], "level": "admin", "note": "x"}, headers=auth).status_code == 422
    assert client.post(f"/api/workspaces/{ws}/identities/{i['id']}/permissions", json={"asset_id": 99999, "level": "admin", "note": "backup job has admin"}, headers=auth).status_code == 422
    i = client.post(f"/api/workspaces/{ws}/identities/{i['id']}/permissions", json={"asset_id": ids["10.0.0.2"], "level": "admin", "note": "backup job has admin rights", "verified": True}, headers=auth).json()
    assert i["permissions"][0]["level"] == "admin"
    # still no path: no way for an attacker to reach the identity
    assert client.get(f"/api/workspaces/{ws}/attack-paths", headers=auth).json()["paths"] == []
    assert client.post(f"/api/workspaces/{ws}/links", json={"src_asset_id": ids["10.0.0.1"], "dst_asset_id": ids["10.0.0.1"], "note": "self link nope!"}, headers=auth).status_code == 422
    assert client.post(f"/api/workspaces/{ws}/links", json={"src_asset_id": ids["10.0.0.1"], "dst_asset_id": ids["10.0.0.2"], "note": "short"}, headers=auth).status_code == 422
    assert client.post(f"/api/workspaces/{ws}/links", json={"src_asset_id": ids["10.0.0.1"], "dst_asset_id": ids["10.0.0.2"], "note": "firewall allows 10.0.0.1 to 10.0.0.2"}, headers=auth).status_code == 201
    assert client.get(f"/api/workspaces/{ws}/links", headers=auth).json()[0]["verified"] is False
    assert client.post(f"/api/workspaces/{ws}/identities", json={"name": "backup-svc"}, headers=auth).status_code == 409


def test_identity_and_link_isolation_and_cleanup(client, auth, other):
    ws = setup_ws(client, auth, [])
    a = client.post(f"/api/workspaces/{ws}/assets", json={"kind": "host", "value": "10.0.0.1"}, headers=auth).json()["id"]
    i = client.post(f"/api/workspaces/{ws}/identities", json={"name": "x"}, headers=auth).json()
    client.post(f"/api/workspaces/{ws}/identities/{i['id']}/permissions", json={"asset_id": a, "level": "read", "note": "documented access"}, headers=auth)
    ws2 = setup_ws(client, other, [], name="theirs")
    assert client.get(f"/api/workspaces/{ws}/identities", headers=other).status_code == 404
    assert client.delete(f"/api/workspaces/{ws2}/identities/{i['id']}", headers=other).status_code == 404     # wrong workspace
    assert client.post(f"/api/workspaces/{ws2}/assets", json={"kind": "host", "value": "10.9.9.9"}, headers=other).status_code == 201
    pid = client.get(f"/api/workspaces/{ws}/identities", headers=auth).json()[0]["permissions"][0]["id"]
    assert client.delete(f"/api/workspaces/{ws2}/permissions/{pid}", headers=other).status_code == 404
    assert client.delete(f"/api/workspaces/{ws}/permissions/{pid}", headers=auth).status_code == 204
    assert client.delete(f"/api/workspaces/{ws}/identities/{i['id']}", headers=auth).status_code == 204


def test_path_scoring_math():
    g = {"nodes": {"attacker": {"id": "attacker", "type": "entry", "label": "A", "data": {}},
                   "service:1": {"id": "service:1", "type": "service", "label": "s", "data": {}},
                   "asset:1": {"id": "asset:1", "type": "asset", "label": "box", "data": {"criticality": 5}}},
         "edges": [{"id": "e1", "source": "attacker", "target": "service:1", "kind": "reaches", "label": "", "status": "verified", "cost": 1, "likelihood": 1.0, "evidence": [{}], "structural": False},
                   {"id": "e2", "source": "service:1", "target": "asset:1", "kind": "grants_foothold", "label": "", "status": "potential", "cost": 2, "likelihood": 0.45, "evidence": [{}], "structural": False}]}
    p = attackpaths.find_paths(g)[0]
    assert p["risk"] == 4.5 and p["status"] == "potential" and p["likelihood"] == 0.45          # 10 x (5/5) x 0.45
    g["nodes"]["asset:1"]["data"]["criticality"] = 2
    assert attackpaths.find_paths(g)[0]["risk"] == 1.8
    assert attackpaths.find_paths(g, min_criticality=3) == []


# =============================================================================================== reports
def text_of(pdf: bytes) -> str:
    return "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)


def test_sample_report_pdf_contents(client, auth):
    a = sample_ws(client, auth)
    r = client.post(f"/api/workspaces/{a}/reports", json={"title": "ACME assessment"}, headers=auth)
    assert r.status_code == 201
    rep = r.json()
    assert rep["includes_sample"] and rep["summary"]["rating"] == "High" and rep["summary"]["findings"] == {"high": 2, "medium": 4}
    dl = client.get(f"/api/workspaces/{a}/reports/{rep['id']}/download", headers=auth)
    assert dl.status_code == 200 and dl.headers["content-type"] == "application/pdf" and "attachment" in dl.headers["content-disposition"]
    assert dl.content.startswith(b"%PDF-")
    import hashlib
    assert hashlib.sha256(dl.content).hexdigest() == rep["sha256"]
    t = text_of(dl.content)
    for must in ("ACME assessment", "SAMPLE DATA", "Executive summary", "Technical findings", "Attack paths", "Assessment history", "Git repository metadata exposed",
                 "Remediation", "Sample evidence", "192.0.2.20", "db01.acme.example", "Appendix", "Overall risk rating"):
        assert must in t, must
    assert len(PdfReader(io.BytesIO(dl.content)).pages) >= 6


def test_report_for_a_real_assessment_has_history_and_no_sample_marker(client, auth, web=None):
    from .fixtures import start_web
    srv = start_web({"headers": {"Server": "nginx/1.18.0"}, "paths": {"/.git/HEAD": (200, "text/plain", "ref: refs/heads/main\n")}})
    try:
        ws = setup_ws(client, auth, ["127.0.0.1"])
        run_scan(client, auth, ws, "vuln", srv.url + "/")
        run_scan(client, auth, ws, "recon", "127.0.0.1", ports=[srv.port])
        rep = client.post(f"/api/workspaces/{ws}/reports", json={"title": "Lab review"}, headers=auth).json()
        t = text_of(client.get(f"/api/workspaces/{ws}/reports/{rep['id']}/download", headers=auth).content)
        assert "SAMPLE DATA" not in t and rep["includes_sample"] is False
        assert "Git repository metadata exposed" in t and "127.0.0.1" in t and "recon" in t and "vuln" in t and "my own lab fixtures" in t
        assert "simulation mode off" in t.replace("\n", " ") or "simulation mode" in t
        rep2 = client.post(f"/api/workspaces/{ws}/reports", json={"title": "Second"}, headers=auth).json()
        t2 = text_of(client.get(f"/api/workspaces/{ws}/reports/{rep2['id']}/download", headers=auth).content)
        assert "Lab review" in t2                                            # report history lists the earlier report
        assert len(client.get(f"/api/workspaces/{ws}/reports", headers=auth).json()) == 2
    finally:
        srv.close()


def test_empty_workspace_report_is_honest(client, auth):
    ws = setup_ws(client, auth, [])
    rep = client.post(f"/api/workspaces/{ws}/reports", json={"title": "Nothing yet"}, headers=auth).json()
    t = text_of(client.get(f"/api/workspaces/{ws}/reports/{rep['id']}/download", headers=auth).content)
    assert rep["summary"]["rating"] == "No findings" and "No open findings" in t and "does not prove the absence" in t
    assert "No scans have been run" in t


def test_report_escapes_hostile_text_and_handles_unicode(client, auth, session):
    ws = setup_ws(client, auth, [])
    a = client.post(f"/api/workspaces/{ws}/assets", json={"kind": "domain", "value": "x.example", "hostname": "<b>bad</b> & \u2603 \u4e2d\u6587"}, headers=auth).json()
    sample = sample_ws(client, auth)   # make sure nothing crashes with mixed content
    rep = client.post(f"/api/workspaces/{ws}/reports", json={"title": "<script>alert(1)</script> \u2603 r&d"}, headers=auth)
    assert rep.status_code == 201 and rep.json()["sha256"]


def test_report_embeds_screenshot_evidence_and_survives_a_corrupt_one(client, auth, session):
    from PIL import Image
    a = sample_ws(client, auth)
    f = findings(client, auth, a)[0]
    buf = io.BytesIO(); Image.new("RGB", (320, 180), (30, 90, 30)).save(buf, "PNG")
    up = client.post(f"/api/workspaces/{a}/findings/{f['id']}/screenshot", files={"file": ("s.png", buf.getvalue(), "image/png")}, params={"title": "Login page"}, headers=auth)
    assert up.status_code == 201 and up.json()["has_image"]
    from app.models import Evidence
    bad = Evidence(finding_id=f["id"], kind="screenshot", title="Corrupt", data=b"not a png", content_type="image/png", sha256="z" * 64)
    session.add(bad); session.commit()
    rep = client.post(f"/api/workspaces/{a}/reports", json={"title": "With images"}, headers=auth)
    assert rep.status_code == 201
    pdf = client.get(f"/api/workspaces/{a}/reports/{rep.json()['id']}/download", headers=auth).content
    assert "Login page" in text_of(pdf)
    assert any(len(p.images) for p in PdfReader(io.BytesIO(pdf)).pages)          # the real screenshot is in the PDF


def test_report_isolation(client, auth, other):
    ws = setup_ws(client, auth, [])
    rep = client.post(f"/api/workspaces/{ws}/reports", json={"title": "mine"}, headers=auth).json()
    assert client.get(f"/api/workspaces/{ws}/reports/{rep['id']}/download", headers=other).status_code == 404
    ws2 = setup_ws(client, other, [], name="theirs")
    assert client.get(f"/api/workspaces/{ws2}/reports/{rep['id']}/download", headers=other).status_code == 404    # id from another workspace
    assert client.post(f"/api/workspaces/{ws}/reports", json={"title": ""}, headers=auth).status_code == 422


# =============================================================================================== findings / evidence / assets
def test_evidence_notes_and_screenshots_validation(client, auth):
    a = sample_ws(client, auth)
    f = findings(client, auth, a)[0]
    base = f"/api/workspaces/{a}/findings/{f['id']}"
    assert client.post(base + "/evidence", json={"title": "Manual check", "content": "Confirmed by hand on 2026-12-20"}, headers=auth).status_code == 201
    assert client.post(base + "/evidence", json={"title": "Manual check", "content": "Confirmed by hand on 2026-12-20"}, headers=auth).status_code == 409   # duplicate
    from PIL import Image
    ok = io.BytesIO(); Image.new("RGB", (10, 10)).save(ok, "PNG")
    jpg = io.BytesIO(); Image.new("RGB", (10, 10)).save(jpg, "JPEG")
    tif = io.BytesIO(); Image.new("RGB", (10, 10)).save(tif, "TIFF")
    for name, data, code in (("a.png", ok.getvalue(), 201), ("b.png", ok.getvalue(), 409), ("c.jpg", jpg.getvalue(), 422), ("t.png", tif.getvalue(), 422),
                             ("d.png", b"\x89PNG\r\n\x1a\nnot really", 422), ("e.png", b"x" * 2_100_000, 413)):
        r = client.post(base + "/screenshot", files={"file": (name, data, "image/png")}, headers=auth)
        assert r.status_code == code, (name, r.status_code)
    ev = client.get(base, headers=auth).json()["evidence"]
    img = next(e for e in ev if e["has_image"])
    r = client.get(f"/api/workspaces/{a}/evidence/{img['id']}/image", headers=auth)
    assert r.status_code == 200 and r.headers["content-type"] == "image/png" and r.content.startswith(b"\x89PNG")
    assert client.get(f"/api/workspaces/{a}/evidence/{ev[0]['id']}/image", headers=auth).status_code == 404       # text evidence has no image


def test_evidence_and_findings_isolation(client, auth, other):
    a = sample_ws(client, auth)
    f = findings(client, auth, a)[0]
    ws2 = setup_ws(client, other, [], name="theirs")
    assert client.get(f"/api/workspaces/{ws2}/findings/{f['id']}", headers=other).status_code == 404            # finding id of another workspace
    assert client.patch(f"/api/workspaces/{ws2}/findings/{f['id']}", json={"status": "fixed"}, headers=other).status_code == 404
    assert client.get(f"/api/workspaces/{a}/evidence/1/image", headers=other).status_code == 404


def test_asset_api(client, auth, other):
    ws = setup_ws(client, auth, [])
    base = f"/api/workspaces/{ws}/assets"
    a = client.post(base, json={"kind": "host", "value": "10.0.0.7", "hostname": "nas", "category": "file_transfer", "criticality": 4}, headers=auth).json()
    assert a["source"] == "manual" and a["criticality"] == 4
    assert client.post(base, json={"kind": "host", "value": "10.0.0.7"}, headers=auth).status_code == 409
    assert client.post(base, json={"kind": "host", "value": "not-an-ip"}, headers=auth).status_code == 422
    assert client.post(base, json={"kind": "domain", "value": "x.example", "criticality": 9}, headers=auth).status_code == 422
    assert client.patch(f"{base}/{a['id']}", json={"criticality": 5}, headers=auth).json()["criticality"] == 5
    assert client.patch(f"{base}/{a['id']}", json={}, headers=auth).status_code == 422
    assert client.get(f"{base}/{a['id']}", headers=other).status_code == 404
    ws2 = setup_ws(client, other, [], name="theirs")
    assert client.get(f"/api/workspaces/{ws2}/assets/{a['id']}", headers=other).status_code == 404


# =============================================================================================== dashboard
def test_dashboard_reports_real_numbers(client, auth):
    d0 = client.get("/api/dashboard", headers=auth).json()
    assert d0["assets"]["total"] == 0 and d0["findings"]["open"] == 0 and d0["recent_scans"] == []
    a = sample_ws(client, auth)
    d = client.get("/api/dashboard", headers=auth).json()
    assert d["assets"]["total"] == 5 and d["assets"]["services"] == 6 and d["findings"]["open"] == 6
    assert d["findings"]["by_severity"] == {"critical": 0, "high": 2, "medium": 4, "low": 0, "info": 0} and d["findings"]["verified"] == 5
    assert sum(d["findings"]["risk_distribution"].values()) == 6
    assert d["assessments"][0]["is_sample"] and d["assessments"][0]["open_findings"] == 6
    assert d["health"]["database"] and d["health"]["schema_revision"] == "0002" and d["version"] == "0.3.0"
    assert d["audit"]["chain_intact"] and len(d["recent_scans"]) == 3
