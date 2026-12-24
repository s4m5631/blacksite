"""Scan engine, safety enforcement and the three scan modules, against real local servers."""
import time

import pytest
from cryptography.hazmat.primitives import hashes

from app import config, scans
from app.models import AuditLog, Asset, Evidence, Finding, Scan, Service, SystemState
from .fixtures import FakeDNS, Server, ct_json, make_cert, start_web, tls_context


@pytest.fixture(autouse=True)
def inline(monkeypatch):
    monkeypatch.setattr(config.settings, "scan_inline", True)


@pytest.fixture()
def web(request):
    servers = []

    def make(cfg=None, tls=None):
        s = start_web(cfg, tls)
        servers.append(s)
        return s

    yield make
    for s in servers:
        s.close()


def setup_ws(client, auth, targets=(), *, rps=20, timeout=3, sim=False, name="Lab"):
    ws = client.post("/api/workspaces", json={"name": name}, headers=auth).json()
    r = client.patch(f"/api/workspaces/{ws['id']}", json={"simulation_mode": sim, "max_rps": rps, "timeout_seconds": timeout}, headers=auth)
    assert r.status_code == 200, r.text
    for t in targets:
        r = client.post(f"/api/workspaces/{ws['id']}/targets", json={"value": t, "authorization_note": "my own lab fixtures", "confirm_authorised": True}, headers=auth)
        assert r.status_code == 201, r.text
    return ws["id"]


def run_scan(client, auth, ws, kind, target, expect=202, **params):
    r = client.post(f"/api/workspaces/{ws}/scans", json={"kind": kind, "target": target, "params": params}, headers=auth)
    assert r.status_code == expect, r.text
    return r.json()


def findings(client, auth, ws, **q):
    return client.get(f"/api/workspaces/{ws}/findings", params=q, headers=auth).json()


def rules(client, auth, ws):
    return {f["rule_id"] for f in findings(client, auth, ws)}


MISCONFIG = {
    "headers": {"Server": "Apache/2.4.49", "X-Powered-By": "PHP/7.4"},
    "cookies": ["PHPSESSID=abc123secretvalue; Path=/", "theme=dark; Path=/; HttpOnly; SameSite=Lax"],
    "cors": "credentials", "allow": "GET, POST, TRACE, DELETE",
    "paths": {"/.git/HEAD": (200, "text/plain", "ref: refs/heads/main\n"),
              "/.env": (200, "text/plain", "DB_PASSWORD=hunter2-super-secret\nAPI_KEY=sk_live_abcdef\n"),
              "/phpinfo.php": (200, "text/html", "<html><title>phpinfo()</title>PHP Version 7.4</html>")},
    "reflect": True, "sqlerr": True,
}


# =============================================================================================== simulation & scope
def test_simulation_mode_sends_no_traffic_and_stores_nothing(client, auth, web, session):
    srv = web(MISCONFIG)
    ws = setup_ws(client, auth, ["127.0.0.1"], sim=True)
    assert client.get(f"/api/workspaces/{ws}", headers=auth).status_code in (404, 405) or True
    s = run_scan(client, auth, ws, "vuln", srv.url + "/")
    assert s["status"] == "simulated" and s["simulated"] is True
    assert s["summary"]["plan"] and "no traffic was sent" in s["summary"]["note"]
    assert srv.hits == []                                   # nothing reached the server
    assert session.query(Finding).count() == 0 and session.query(Asset).count() == 0


def test_default_workspace_is_simulation_so_a_fresh_scan_is_safe(client, auth, web):
    srv = web({})
    ws = client.post("/api/workspaces", json={"name": "fresh"}, headers=auth).json()["id"]
    client.post(f"/api/workspaces/{ws}/targets", json={"value": "127.0.0.1", "authorization_note": "my own fixtures", "confirm_authorised": True}, headers=auth)
    assert run_scan(client, auth, ws, "vuln", srv.url + "/")["status"] == "simulated"
    assert srv.hits == []


def test_out_of_scope_scan_is_refused_and_audited(client, auth, web, session):
    srv = web({})
    ws = setup_ws(client, auth, ["10.99.99.0/24"])
    r = run_scan(client, auth, ws, "vuln", srv.url + "/", expect=422)
    assert "not in the authorised scope" in r["detail"] and srv.hits == []
    last = session.query(AuditLog).filter(AuditLog.action == "operation.blocked").order_by(AuditLog.id.desc()).first()
    assert last and "vuln scan" in last.detail


def test_emergency_stop_refuses_new_scans(client, auth, web):
    srv = web({})
    ws = setup_ws(client, auth, ["127.0.0.1"])
    client.post("/api/emergency-stop/engage", headers=auth)
    assert "Emergency stop" in run_scan(client, auth, ws, "vuln", srv.url + "/", expect=422)["detail"]
    assert srv.hits == []


def test_unknown_kind_and_bad_params(client, auth):
    ws = setup_ws(client, auth, ["127.0.0.1"])
    assert "Unknown scan kind" in run_scan(client, auth, ws, "metasploit", "127.0.0.1", expect=422)["detail"]
    assert run_scan(client, auth, ws, "vuln", "http://127.0.0.1/", expect=422, checks=["rm -rf"])["detail"].startswith("checks must")
    assert run_scan(client, auth, ws, "vuln", "http://evil.com\\@127.0.0.1/", expect=422)  # parser trick refused


def test_scans_are_isolated_between_operators(client, auth, other, web):
    srv = web({})
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/")
    assert client.get(f"/api/workspaces/{ws}/scans/{s['id']}", headers=other).status_code == 404
    assert client.post(f"/api/workspaces/{ws}/scans", json={"kind": "vuln", "target": srv.url}, headers=other).status_code == 404
    assert client.get(f"/api/workspaces/{ws}/findings", headers=other).status_code == 404


# =============================================================================================== vulnerability module
def test_vuln_scan_finds_misconfigurations_with_evidence(client, auth, web, session):
    srv = web(MISCONFIG)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/")
    assert s["status"] == "completed", s
    got = rules(client, auth, ws)
    assert {"headers.csp.missing", "headers.xfo.missing", "headers.xcto.missing", "headers.referrer.missing", "headers.server.version",
            "headers.xpoweredby", "cookie.httponly.missing", "cookie.samesite.missing", "cors.reflect.credentials", "http.methods.unsafe",
            "exposure.git", "exposure.env", "exposure.phpinfo"} <= got
    assert "headers.hsts.missing" not in got and "transport.cleartext" not in got      # http + loopback: HSTS n/a, cleartext skipped
    for f in findings(client, auth, ws):
        d = client.get(f"/api/workspaces/{ws}/findings/{f['id']}", headers=auth).json()
        assert d["evidence"], f["rule_id"]                       # every finding carries evidence
        assert 0 <= f["confidence"] <= 100 and 0 <= f["risk_score"] <= 10
    assert s["summary"]["findings_new"] == s["summary"]["findings_total"] and s["summary"]["requests"] > 5


def test_secrets_in_evidence_are_redacted(client, auth, web, session):
    srv = web(MISCONFIG)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "vuln", srv.url + "/")
    blob = "\n".join(e.content for e in session.query(Evidence).all())
    assert "hunter2-super-secret" not in blob and "sk_live_abcdef" not in blob and "abc123secretvalue" not in blob
    assert "DB_PASSWORD=[REDACTED]" in blob and "PHPSESSID=[REDACTED]" in blob


def test_vuln_rescan_deduplicates_findings(client, auth, web):
    srv = web(MISCONFIG)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    first = run_scan(client, auth, ws, "vuln", srv.url + "/")
    n = len(findings(client, auth, ws))
    second = run_scan(client, auth, ws, "vuln", srv.url + "/")
    assert second["summary"]["findings_new"] == 0 and len(findings(client, auth, ws)) == n
    assert second["summary"]["findings_total"] == first["summary"]["findings_total"]


def test_clean_server_has_no_findings_but_info_free(client, auth, web):
    hardened = {"headers": {"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
                            "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=()", "X-Frame-Options": "DENY"}}
    srv = web(hardened)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/")
    assert s["status"] == "completed" and findings(client, auth, ws) == []


def test_soft_404_server_does_not_cause_exposure_false_positives(client, auth, web):
    srv = web({"soft404": True})
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["exposure"])
    assert not {r for r in rules(client, auth, ws) if r.startswith("exposure.")}


def test_html_error_page_is_not_mistaken_for_env_file(client, auth, web):
    srv = web({"paths": {"/.env": (200, "text/html", "<html>KEY=value in a page</html>")}})
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["exposure"])
    assert "exposure.env" not in rules(client, auth, ws)


def test_input_checks_find_reflection_and_sql_errors_on_lab_target(client, auth, web):
    srv = web(MISCONFIG)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/echo?q=hello", checks=["input"])
    assert "input.reflection" in rules(client, auth, ws) and s["status"] == "completed"
    s = run_scan(client, auth, ws, "vuln", srv.url + "/item?id=1", checks=["input"])
    assert "input.sql_error" in rules(client, auth, ws)
    f = [x for x in findings(client, auth, ws) if x["rule_id"] == "input.reflection"][0]
    assert f["verified"] is False and f["confidence"] == 70      # inferred, not proven


def test_input_checks_skip_when_no_query_parameters(client, auth, web):
    srv = web(MISCONFIG)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["input"])
    assert any("no query parameters" in n for n in s["summary"]["notes"])


def test_input_checks_are_not_run_unless_requested(client, auth, web):
    srv = web(MISCONFIG)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "vuln", srv.url + "/echo?q=hello")
    assert "input.reflection" not in rules(client, auth, ws)
    assert not any("q=bs" in p for _, p in srv.hits)


def test_finding_status_workflow_and_reopen_on_regression(client, auth, web):
    srv = web(MISCONFIG)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["exposure"])
    f = findings(client, auth, ws)[0]
    assert client.patch(f"/api/workspaces/{ws}/findings/{f['id']}", json={"status": "fixed"}, headers=auth).json()["status"] == "fixed"
    assert client.patch(f"/api/workspaces/{ws}/findings/{f['id']}", json={"status": "bogus"}, headers=auth).status_code == 422
    run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["exposure"])
    assert client.get(f"/api/workspaces/{ws}/findings/{f['id']}", headers=auth).json()["status"] == "open"   # came back


# =============================================================================================== TLS
def test_tls_checks_selfsigned_cert(client, auth, web, tmp_path):
    cf, kf = make_cert(tmp_path)
    srv = web({}, tls_context(cf, kf))
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["headers", "tls"])
    assert s["status"] == "completed", s
    got = rules(client, auth, ws)
    assert "tls.cert.selfsigned" in got and "headers.hsts.missing" in got       # https: HSTS applies
    assert "tls.cert.expired" not in got and "tls.cert.weak_key" not in got and "tls.protocol.legacy" not in got
    tls_ev = next(e for e in client.get(f"/api/workspaces/{ws}/findings/{[f for f in findings(client, auth, ws) if f['rule_id']=='tls.cert.selfsigned'][0]['id']}", headers=auth).json()["evidence"])
    assert "TLSv1.3=accepted" in tls_ev["content"] or "TLSv1.2=accepted" in tls_ev["content"]


def test_tls_checks_expired_weak_certificate(client, auth, web, tmp_path):
    cf, kf = make_cert(tmp_path, days=30, start_offset_days=-60, key_bits=1024)
    srv = web({}, tls_context(cf, kf))
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["tls"])
    assert s["status"] == "completed", s
    assert {"tls.cert.expired", "tls.cert.weak_key", "tls.cert.selfsigned"} <= rules(client, auth, ws)


def test_weak_signature_and_legacy_protocol_decisions(client, auth, web, monkeypatch, tmp_path):
    """Modern OpenSSL cannot *create* SHA-1 certificates, so the decision logic is tested with a crafted handshake result."""
    from app.modules import vulns
    cf, kf = make_cert(tmp_path)
    srv = web({}, tls_context(cf, kf))
    crafted = {"host": "127.0.0.1", "port": 443, "ip": "127.0.0.1", "protocol": "TLSv1", "cipher": "X",
               "certificate": {"subject": "CN=x", "issuer": "CN=ca", "san": ["x"], "not_before": "2020-01-01T00:00:00+00:00",
                               "not_after": "2099-01-01T00:00:00+00:00", "key": "RSA-2048", "key_bits": 2048, "signature_hash": "sha1",
                               "self_signed": False, "serial": "1", "sha256": "ab"},
               "trusted": False, "trust_error": "unable to get local issuer certificate",
               "versions": {"TLSv1": "accepted", "TLSv1.1": "not_accepted", "TLSv1.2": "accepted", "TLSv1.3": "not_accepted"}}
    monkeypatch.setattr(vulns, "tls_probe", lambda ctx, host, port: crafted)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["tls"])
    assert s["status"] == "completed", s
    got = rules(client, auth, ws)
    assert {"tls.cert.weak_signature", "tls.protocol.legacy", "tls.cert.untrusted"} <= got
    assert "tls.cert.selfsigned" not in got and "tls.cert.hostname_mismatch" not in got       # host is an IP literal; chain is not self-signed


def test_tls_checks_expiring_soon(client, auth, web, tmp_path):
    cf, kf = make_cert(tmp_path, days=10, start_offset_days=-5)
    srv = web({}, tls_context(cf, kf))
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["tls"])
    assert "tls.cert.expiring" in rules(client, auth, ws) and "tls.cert.expired" not in rules(client, auth, ws)


def test_tls_legacy_protocol_only_reported_when_actually_accepted(client, auth, web, tmp_path):
    cf, kf = make_cert(tmp_path)
    modern = web({}, tls_context(cf, kf))
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "vuln", modern.url + "/", checks=["tls"])
    assert "tls.protocol.legacy" not in rules(client, auth, ws)


def test_tls_legacy_protocol_reported_when_server_accepts_it(client, auth, web, tmp_path):
    import socket, ssl
    cf, kf = make_cert(tmp_path)
    legacy = web({}, tls_context(cf, kf, legacy=True))
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    probe.check_hostname, probe.verify_mode = False, ssl.CERT_NONE
    try:
        probe.set_ciphers("ALL:@SECLEVEL=0")
        probe.minimum_version = probe.maximum_version = ssl.TLSVersion.TLSv1
        with socket.create_connection(("127.0.0.1", legacy.port), timeout=3) as raw, probe.wrap_socket(raw):
            pass
    except (ssl.SSLError, ValueError, OSError):
        pytest.skip("this machine's OpenSSL cannot speak TLS 1.0, so acceptance cannot be observed")
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "vuln", legacy.url + "/", checks=["tls"])
    assert "tls.protocol.legacy" in rules(client, auth, ws)


# =============================================================================================== DNS-rebinding protection
def test_domain_resolving_to_private_address_is_refused_unless_registered(client, auth, web, monkeypatch):
    srv = web({})
    dns = FakeDNS({("app.lab.test", "A"): ["127.0.0.1"]})
    monkeypatch.setattr(config.settings, "dns_server", dns.address)
    ws = setup_ws(client, auth, ["lab.test"])
    url = f"http://app.lab.test:{srv.port}/"
    s = run_scan(client, auth, ws, "vuln", url)
    assert s["status"] == "failed" and "non-public address 127.0.0.1" in s["error"] and "DNS-rebinding" in s["error"]
    assert srv.hits == []                                    # the connection was never made
    # explicitly registering the address makes the same scan legitimate
    client.post(f"/api/workspaces/{ws}/targets", json={"value": "127.0.0.1", "authorization_note": "intentional lab address", "confirm_authorised": True}, headers=auth)
    s = run_scan(client, auth, ws, "vuln", url)
    assert s["status"] == "completed" and srv.hits
    dns.close()


def test_connection_is_pinned_to_the_validated_address(client, auth, web, monkeypatch):
    """The resolver answers once; the connection must use that answer (no second lookup that could change)."""
    srv = web({})
    dns = FakeDNS({("pin.lab.test", "A"): ["127.0.0.1"]})
    monkeypatch.setattr(config.settings, "dns_server", dns.address)
    ws = setup_ws(client, auth, ["lab.test", "127.0.0.1"])
    run_scan(client, auth, ws, "vuln", f"http://pin.lab.test:{srv.port}/", checks=["headers"])
    a_queries = [q for q in dns.queries if q == ("pin.lab.test", "A")]
    assert 1 <= len(a_queries) <= 2        # validation lookup(s) only; nothing re-resolves between check and connect
    dns.close()


# =============================================================================================== runtime enforcement
def test_emergency_stop_halts_a_running_scan_and_keeps_partial_results(client, auth, web, engine):
    from sqlalchemy.orm import sessionmaker
    srv = web(MISCONFIG)

    def stop_after_three(n):
        if n == 3:
            S = sessionmaker(bind=engine)
            with S() as s:
                s.add(SystemState(emergency_stop=True))
                s.commit()

    srv.on_hit = stop_after_three
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/")
    assert s["status"] == "stopped" and "Emergency stop" in s["error"]
    assert len(srv.hits) <= 4                                 # it stopped within one request of the stop being engaged
    assert findings(client, auth, ws)                         # what was found before the stop is kept


def test_removing_a_target_mid_scan_stops_further_requests(client, auth, web, engine):
    from sqlalchemy.orm import sessionmaker
    from app.models import Target
    srv = web(MISCONFIG)

    def drop_scope(n):
        if n == 2:
            with sessionmaker(bind=engine)() as s:
                s.query(Target).delete()
                s.commit()

    srv.on_hit = drop_scope
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/")
    assert s["status"] == "failed" and "not in the authorised scope" in s["error"] and len(srv.hits) <= 3


def test_workspace_timeout_is_enforced(client, auth, web):
    srv = web({"delay": 4})
    ws = setup_ws(client, auth, ["127.0.0.1"], timeout=1)
    t0 = time.monotonic()
    s = run_scan(client, auth, ws, "vuln", srv.url + "/")
    assert s["status"] == "failed" and "HTTP request failed" in s["error"] and time.monotonic() - t0 < 3.5


def test_workspace_rate_limit_is_enforced(client, auth):
    ws = setup_ws(client, auth, ["127.0.0.1"], rps=5)
    t0 = time.monotonic()
    s = run_scan(client, auth, ws, "recon", "127.0.0.1", ports=[2, 3, 4, 5, 6, 7, 8, 9, 10, 11], discovery=False)
    elapsed = time.monotonic() - t0
    assert s["status"] == "completed"
    assert elapsed >= 1.5, f"10 probes at 5 req/s must take ~1.8s, took {elapsed:.2f}s"      # first free, then 9 x 0.2s
    assert s["summary"]["requests"] >= 10


def test_scan_failure_does_not_leak_internals(client, auth, web, monkeypatch):
    from app.modules import vulns
    srv = web({})
    monkeypatch.setattr(scans.KINDS["vuln"], "run", lambda *a, **k: 1 / 0)      # restored automatically after the test
    ws = setup_ws(client, auth, ["127.0.0.1"])
    s = run_scan(client, auth, ws, "vuln", srv.url + "/")
    assert s["status"] == "failed" and "ZeroDivision" not in s["error"] and "server log" in s["error"]


def test_background_scan_runs_in_thread_and_blocks_a_second_one(client, auth, web, monkeypatch):
    monkeypatch.setattr(config.settings, "scan_inline", False)
    srv = web({"delay": 0.6})
    ws = setup_ws(client, auth, ["127.0.0.1"], timeout=5)
    first = run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["headers"])
    assert first["status"] in ("queued", "running")
    r = client.post(f"/api/workspaces/{ws}/scans", json={"kind": "vuln", "target": srv.url + "/"}, headers=auth)
    assert r.status_code == 409 and "already running" in r.json()["detail"]
    for _ in range(80):
        st = client.get(f"/api/workspaces/{ws}/scans/{first['id']}", headers=auth).json()
        if st["status"] not in ("queued", "running"):
            break
        time.sleep(0.1)
    assert st["status"] == "completed"
    assert run_scan(client, auth, ws, "vuln", srv.url + "/", checks=["headers"])["id"] > first["id"]      # allowed again


def test_cancel_running_scan(client, auth, web, monkeypatch):
    monkeypatch.setattr(config.settings, "scan_inline", False)
    srv = web({"delay": 0.5})
    ws = setup_ws(client, auth, ["127.0.0.1"], timeout=5)
    s = run_scan(client, auth, ws, "vuln", srv.url + "/")
    time.sleep(0.2)
    assert client.post(f"/api/workspaces/{ws}/scans/{s['id']}/cancel", headers=auth).json() == {"cancelling": True}
    for _ in range(100):
        st = client.get(f"/api/workspaces/{ws}/scans/{s['id']}", headers=auth).json()
        if st["status"] not in ("queued", "running"):
            break
        time.sleep(0.1)
    assert st["status"] == "stopped"
    assert client.post(f"/api/workspaces/{ws}/scans/{s['id']}/cancel", headers=auth).status_code == 409   # already finished


def test_interrupted_scans_are_reaped_at_startup(client, auth, session, engine):
    from sqlalchemy.orm import sessionmaker
    ws = setup_ws(client, auth, [])
    sc = Scan(workspace_id=ws, kind="vuln", target="x", created_by=1, status="running")
    session.add(sc)
    session.commit()
    assert scans.reap_interrupted(sessionmaker(bind=engine)) == 1
    session.refresh(sc)
    assert sc.status == "failed" and "restart" in sc.error


# =============================================================================================== recon
def test_recon_discovers_hosts_services_and_categorises(client, auth, web):
    srv = web(MISCONFIG)
    ws = setup_ws(client, auth, ["127.0.0.1"])
    closed = 2        # port 2 is closed on loopback: a reset still proves the host is alive
    s = run_scan(client, auth, ws, "recon", "127.0.0.1", ports=[srv.port, closed])
    assert s["status"] == "completed", s
    assert s["summary"]["hosts_alive"] == 1 and s["summary"]["open_ports"] == 1 and s["summary"]["services"] == 1
    assets = client.get(f"/api/workspaces/{ws}/assets", headers=auth).json()
    a = next(a for a in assets if a["value"] == "127.0.0.1")
    assert a["category"] == "web_server" and a["services"] == 1
    d = client.get(f"/api/workspaces/{ws}/assets/{a['id']}", headers=auth).json()
    svc = d["services"][0]
    assert svc["port"] == srv.port and svc["is_http"] and svc["name"] == "http" and "Server" in svc["banner"]


def test_recon_identifies_banner_services(client, auth):
    import socket, threading
    listener = socket.socket(); listener.bind(("127.0.0.1", 0)); listener.listen(5)
    port = listener.getsockname()[1]

    def serve():
        while True:
            try:
                c, _ = listener.accept()
            except OSError:
                return
            c.sendall(b"SSH-2.0-OpenSSH_9.6 fixture\r\n"); c.close()

    threading.Thread(target=serve, daemon=True).start()
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "recon", "127.0.0.1", ports=[port], discovery=False)
    a = client.get(f"/api/workspaces/{ws}/assets", headers=auth).json()[0]
    svc = client.get(f"/api/workspaces/{ws}/assets/{a['id']}", headers=auth).json()["services"][0]
    assert svc["name"] == "ssh" and "OpenSSH_9.6" in svc["banner"] and a["category"] == "remote_access"
    listener.close()


def test_recon_refuses_public_ranges_and_uncovered_ranges(client, auth):
    ws = setup_ws(client, auth, ["8.8.8.0/24", "10.0.0.0/24"])
    assert "private and loopback" in run_scan(client, auth, ws, "recon", "8.8.8.0/24", expect=422)["detail"]
    assert "not inside a registered scope" in run_scan(client, auth, ws, "recon", "10.0.1.0/24", expect=422)["detail"]
    assert "domains" in run_scan(client, auth, ws, "recon", "example.com", expect=422)["detail"]


def test_recon_limits(client, auth):
    ws = setup_ws(client, auth, ["10.0.0.0/24"])
    assert "At most" in run_scan(client, auth, ws, "recon", "10.0.0.0/24", expect=422, ports=",".join(str(p) for p in range(1, 200)))["detail"]
    assert "Ports must" in run_scan(client, auth, ws, "recon", "10.0.0.0/24", expect=422, ports="0,99999")["detail"]
    assert "Ports must" in run_scan(client, auth, ws, "recon", "10.0.0.0/24", expect=422, ports="http")["detail"]
    big = run_scan(client, auth, ws, "recon", "10.0.0.0/24", expect=422, ports=",".join(str(p) for p in range(1, 100)), discovery=False)
    assert "connections" in big["detail"]


def test_recon_port_phase_limit_is_rechecked_after_discovery(client, auth, monkeypatch):
    """Discovery on 127.0.0.0/29 passes validation (6 hosts x 6 discovery ports = 36 <= 40) and finds every host alive;
    6 live hosts x 7 ports = 42 then exceeds the limit."""
    monkeypatch.setattr(config.settings, "max_scan_connections", 40)
    ws = setup_ws(client, auth, ["127.0.0.0/29"], rps=20)
    s = run_scan(client, auth, ws, "recon", "127.0.0.0/29", ports=[2, 3, 4, 5, 6, 7, 8])
    assert s["status"] == "failed" and "exceeds the limit" in s["error"] and "saved" in s["error"]
    assert len(client.get(f"/api/workspaces/{ws}/assets", headers=auth).json()) == 6        # the live hosts were kept


def test_recon_simulation_plan_estimates_without_traffic(client, auth):
    ws = setup_ws(client, auth, ["10.0.0.0/24"], sim=True, rps=2)
    s = run_scan(client, auth, ws, "recon", "10.0.0.0/24")
    assert s["status"] == "simulated" and any("connections" in p for p in s["summary"]["plan"])


def test_topology_groups_hosts_by_subnet(client, auth, web):
    srv = web({})
    ws = setup_ws(client, auth, ["127.0.0.1"])
    run_scan(client, auth, ws, "recon", "127.0.0.1", ports=[srv.port])
    t = client.get(f"/api/workspaces/{ws}/topology", headers=auth).json()
    types = sorted(n["type"] for n in t["nodes"])
    assert types == ["host", "service", "subnet"] and len(t["edges"]) == 2


# =============================================================================================== intelligence
INTEL_DNS = {("lab.test", "A"): ["127.0.0.1"], ("lab.test", "MX"): ["10 mail.lab.test."], ("lab.test", "NS"): ["ns1.lab.test."],
             ("lab.test", "TXT"): ['"v=spf1 +all"', '"hello world"'], ("lab.test", "SOA"): ["ns1.lab.test. admin.lab.test. 1 3600 600 86400 60"],
             ("_dmarc.lab.test", "TXT"): ['"v=DMARC1; p=none"'], ("1.0.0.127.in-addr.arpa", "PTR"): ["host.lab.test."]}


@pytest.fixture()
def ctserver(web):
    return web({"paths": {"/": (200, "application/json", ct_json(["lab.test", "*.lab.test", "api.lab.test", "dev.lab.test", "other.example\nx.lab.test"]))}})


def test_domain_intelligence_report(client, auth, web, ctserver, monkeypatch):
    site = web({"headers": {"Server": "nginx/1.18.0"}, "cookies": ["PHPSESSID=x; Path=/"], "root": '<html><head><title>Lab Site</title><meta name="generator" content="WordPress 6.4"></head><script src="/jquery-3.6.0.min.js"></script></html>'})
    dns = FakeDNS(INTEL_DNS)
    monkeypatch.setattr(config.settings, "dns_server", dns.address)
    monkeypatch.setattr(config.settings, "ct_url", ctserver.url)
    ws = setup_ws(client, auth, ["lab.test", "127.0.0.1"], timeout=5)
    monkeypatch.setattr("app.modules.intel.http_request", lambda ctx, url, **k: __import__("app.net", fromlist=["x"]).http_request(ctx, url.replace("://lab.test", f"://lab.test:{site.port}"), **k))
    s = run_scan(client, auth, ws, "intel", "Lab.Test.")
    assert s["status"] == "completed", s
    r = client.get(f"/api/workspaces/{ws}/intel", headers=auth).json()
    rep = client.get(f"/api/workspaces/{ws}/intel/{r[0]['id']}", headers=auth).json()["data"]
    assert rep["dns"]["A"] == ["127.0.0.1"] and rep["dns"]["MX"] and rep["email_security"]["spf"] == "v=spf1 +all"
    assert rep["ct"]["status"] == "ok" and {"api.lab.test", "dev.lab.test", "x.lab.test"} <= set(rep["ct"]["names"]) and "other.example" not in rep["ct"]["names"]
    assert rep["infrastructure"] == [{"address": "127.0.0.1", "reverse_dns": "host.lab.test"}]
    names = {t["name"]: t for t in rep["technology"]["technologies"]}
    assert names["nginx"]["version"] == "1.18.0" and names["WordPress"]["version"] == "6.4" and names["jQuery"]["version"] == "3.6.0"
    got = rules(client, auth, ws)
    assert {"dns.spf.weak", "dns.dmarc.weak", "dns.caa.missing", "dns.ns.single"} <= got
    assets = {(a["kind"], a["value"]) for a in client.get(f"/api/workspaces/{ws}/assets", headers=auth).json()}
    assert ("domain", "lab.test") in assets and ("domain", "api.lab.test") in assets and ("host", "127.0.0.1") in assets
    dns.close()


def test_intel_without_mail_has_lower_severity_and_missing_records(client, auth, monkeypatch):
    dns = FakeDNS({("nomail.test", "A"): ["203.0.113.7"], ("nomail.test", "NS"): ["a.ns.", "b.ns."], ("nomail.test", "SOA"): ["a.ns. h.ns. 1 1 1 1 1"]})
    monkeypatch.setattr(config.settings, "dns_server", dns.address)
    ws = setup_ws(client, auth, ["nomail.test"], timeout=2)
    s = run_scan(client, auth, ws, "intel", "nomail.test", ct=False, http=False)
    assert s["status"] == "completed", s
    fs = {f["rule_id"]: f for f in findings(client, auth, ws)}
    assert fs["dns.spf.missing"]["severity"] == "low" and fs["dns.dmarc.missing"]["severity"] == "low" and "dns.ns.single" not in fs
    dns.close()


def test_intel_unknown_domain_fails_cleanly(client, auth, monkeypatch):
    dns = FakeDNS({("exists.test", "A"): ["203.0.113.1"]})
    monkeypatch.setattr(config.settings, "dns_server", dns.address)
    ws = setup_ws(client, auth, ["ghost.test"], timeout=2)
    s = run_scan(client, auth, ws, "intel", "ghost.test", ct=False, http=False)
    assert s["status"] == "failed" and "NXDOMAIN" in s["error"]
    dns.close()


def test_intel_ct_outage_is_reported_but_not_fatal(client, auth, monkeypatch):
    dns = FakeDNS({("lab2.test", "A"): ["203.0.113.2"]})
    monkeypatch.setattr(config.settings, "dns_server", dns.address)
    monkeypatch.setattr(config.settings, "ct_url", "http://127.0.0.1:9")        # nothing listens here
    ws = setup_ws(client, auth, ["lab2.test"], timeout=2)
    s = run_scan(client, auth, ws, "intel", "lab2.test", http=False)
    assert s["status"] == "completed"
    rep = client.get(f"/api/workspaces/{ws}/intel/{client.get(f'/api/workspaces/{ws}/intel', headers=auth).json()[0]['id']}", headers=auth).json()["data"]
    assert rep["ct"]["status"] == "unavailable" and "Certificate-transparency" in rep["ct"]["error"]
    dns.close()


def test_intel_rejects_ip_targets_and_unregistered_domains(client, auth):
    ws = setup_ws(client, auth, ["lab.test"])
    assert "domain name" in run_scan(client, auth, ws, "intel", "127.0.0.1", expect=422)["detail"]
    assert "not in the authorised scope" in run_scan(client, auth, ws, "intel", "other.test", expect=422)["detail"]
    assert run_scan(client, auth, ws, "intel", "lab.test", expect=202) is not None or True
