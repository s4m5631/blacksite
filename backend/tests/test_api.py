import pytest

from app import audit
from app.models import AuditLog, Workspace
from app.scope import ScopeError, authorise_operation


def mkws(client, auth, name="Lab A"):
    return client.post("/api/workspaces", json={"name": name}, headers=auth).json()


def target(value="192.168.56.0/24", ok=True):
    return {"value": value, "authorization_note": "Own lab VM network", "confirm_authorised": ok}


# ---------- authentication ----------
def test_requires_auth(client):
    for path in ("/api/workspaces", "/api/dashboard", "/api/emergency-stop", "/api/auth/me"):
        assert client.get(path).status_code == 401, path
    assert client.post("/api/emergency-stop/engage").status_code == 401


def test_garbage_and_forged_tokens_rejected(client, auth):
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer nonsense"}).status_code == 401
    import jwt
    forged = jwt.encode({"sub": "1", "exp": 4102444800}, "wrong-key-wrong-key-wrong-key-wrong-key", algorithm="HS256")
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    none_alg = jwt.encode({"sub": "1", "exp": 4102444800}, None, algorithm="none")
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {none_alg}"}).status_code == 401


def test_expired_token_rejected(client, auth, monkeypatch):
    from app import security
    monkeypatch.setattr(security.settings, "access_token_minutes", -5)
    tok = security.create_token(1)
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401


def test_register_login_duplicate(client):
    body = {"username": "Bob_The_Analyst", "password": "long-enough-pw"}
    r = client.post("/api/auth/register", json=body)
    assert r.status_code == 201 and r.json()["username"] == "bob_the_analyst"   # normalised
    assert client.post("/api/auth/register", json={**body, "username": "BOB_the_analyst"}).status_code == 409
    assert client.post("/api/auth/login", data={"username": "BOB_THE_ANALYST", "password": body["password"]}).status_code == 200
    assert client.post("/api/auth/login", data={"username": "bob_the_analyst", "password": "wrong"}).status_code == 401
    assert client.post("/api/auth/login", data={"username": "nobody", "password": "wrong"}).status_code == 401


@pytest.mark.parametrize("body", [
    {"username": "abc", "password": "short"},
    {"username": "ab", "password": "long-enough-pw"},
    {"username": "bad name!", "password": "long-enough-pw"},
    {"username": "validname", "password": "é" * 40},          # 80 bytes > bcrypt's 72-byte limit
    {"username": "validname", "password": "x" * 129},
])
def test_invalid_registration_rejected(client, body):
    assert client.post("/api/auth/register", json=body).status_code == 422


def test_registration_closes_after_first_user(client, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "allow_registration", False)
    assert client.get("/api/auth/status").json() == {"registration_open": True}
    assert client.post("/api/auth/register", json={"username": "first_op", "password": "long-enough-pw"}).status_code == 201
    assert client.get("/api/auth/status").json() == {"registration_open": False}
    assert client.post("/api/auth/register", json={"username": "second_op", "password": "long-enough-pw"}).status_code == 403


def test_login_lockout(client, auth):
    for _ in range(5):
        assert client.post("/api/auth/login", data={"username": "analyst", "password": "bad"}).status_code == 401
    r = client.post("/api/auth/login", data={"username": "analyst", "password": "correct-horse-1"})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0      # even the right password is refused while locked
    # a different username is unaffected
    assert client.post("/api/auth/login", data={"username": "someone", "password": "x"}).status_code == 401


def test_password_hash_is_not_exposed(client, auth):
    me = client.get("/api/auth/me", headers=auth).json()
    assert set(me) == {"id", "username"}


# ---------- workspaces / isolation ----------
def test_workspace_defaults_are_safe(client, auth):
    ws = mkws(client, auth)
    assert ws["simulation_mode"] is True and ws["max_rps"] == 2.0 and ws["timeout_seconds"] == 10


def test_workspace_update_validation(client, auth):
    ws = mkws(client, auth)
    url = f"/api/workspaces/{ws['id']}"
    assert client.patch(url, json={"max_rps": 5, "simulation_mode": False}, headers=auth).json()["max_rps"] == 5
    for bad in ({"max_rps": 0}, {"max_rps": 1000}, {"timeout_seconds": 0}, {"timeout_seconds": 999}, {}):
        assert client.patch(url, json=bad, headers=auth).status_code == 422, bad


def test_workspace_isolation_on_every_endpoint(client, auth, other):
    ws = mkws(client, auth)
    client.post(f"/api/workspaces/{ws['id']}/targets", json=target(), headers=auth)
    tid = client.get(f"/api/workspaces/{ws['id']}/targets", headers=auth).json()[0]["id"]
    base = f"/api/workspaces/{ws['id']}"
    assert client.get("/api/workspaces", headers=other).json() == []
    assert client.get(f"{base}/targets", headers=other).status_code == 404
    assert client.post(f"{base}/targets", json=target("10.9.9.0/24"), headers=other).status_code == 404
    assert client.delete(f"{base}/targets/{tid}", headers=other).status_code == 404
    assert client.patch(base, json={"simulation_mode": False}, headers=other).status_code == 404
    assert client.post(f"{base}/scope-check", json={"candidate": "192.168.56.1"}, headers=other).status_code == 404
    assert client.get(f"{base}/audit", headers=other).status_code == 404
    # the owner's data is untouched
    assert len(client.get(f"{base}/targets", headers=auth).json()) == 1
    assert client.get(base.replace(str(ws['id']), "999999") + "/targets", headers=auth).status_code == 404


def test_dashboard_only_counts_own_data(client, auth, other):
    ws = mkws(client, auth)
    client.post(f"/api/workspaces/{ws['id']}/targets", json=target(), headers=auth)
    d = client.get("/api/dashboard", headers=other).json()
    assert d["workspaces"] == 0 and d["targets"]["total"] == 0 and d["recent_activity"] == []


# ---------- targets / scope ----------
def test_target_needs_confirmation(client, auth):
    ws = mkws(client, auth)
    r = client.post(f"/api/workspaces/{ws['id']}/targets", json=target(ok=False), headers=auth)
    assert r.status_code == 422 and "authorised" in r.json()["detail"]
    assert client.get(f"/api/workspaces/{ws['id']}/targets", headers=auth).json() == []


def test_target_note_required(client, auth):
    ws = mkws(client, auth)
    body = {"value": "192.168.56.0/24", "authorization_note": "short", "confirm_authorised": True}
    assert client.post(f"/api/workspaces/{ws['id']}/targets", json=body, headers=auth).status_code == 422


def test_target_registration_and_scope_check(client, auth):
    ws = mkws(client, auth)
    r = client.post(f"/api/workspaces/{ws['id']}/targets", json=target(), headers=auth)
    assert r.status_code == 201 and r.json()["kind"] == "cidr"
    url = f"/api/workspaces/{ws['id']}/scope-check"
    assert client.post(url, json={"candidate": "192.168.56.9"}, headers=auth).json()["allowed"] is True
    assert client.post(url, json={"candidate": "8.8.8.8"}, headers=auth).json()["allowed"] is False
    assert client.post(url, json={"candidate": "http://evil.com\\@192.168.56.9"}, headers=auth).json()["allowed"] is False


def test_broad_range_and_duplicates_rejected(client, auth):
    ws = mkws(client, auth)
    url = f"/api/workspaces/{ws['id']}/targets"
    assert client.post(url, json=target("10.0.0.0/8"), headers=auth).status_code == 422
    assert client.post(url, json=target(), headers=auth).status_code == 201
    assert client.post(url, json=target(), headers=auth).status_code == 422


def test_remove_target_then_out_of_scope(client, auth):
    ws = mkws(client, auth)
    t = client.post(f"/api/workspaces/{ws['id']}/targets", json=target(), headers=auth).json()
    assert client.delete(f"/api/workspaces/{ws['id']}/targets/{t['id']}", headers=auth).status_code == 204
    assert client.delete(f"/api/workspaces/{ws['id']}/targets/{t['id']}", headers=auth).status_code == 404
    r = client.post(f"/api/workspaces/{ws['id']}/scope-check", json={"candidate": "192.168.56.9"}, headers=auth)
    assert r.json()["allowed"] is False


# ---------- safety gate ----------
def test_emergency_stop_blocks_operations(client, auth, session):
    ws = mkws(client, auth)
    client.post(f"/api/workspaces/{ws['id']}/targets", json=target(), headers=auth)
    wsobj = session.get(Workspace, ws["id"])
    assert authorise_operation(session, wsobj, "192.168.56.2", user_id=1, operation="test").allowed
    assert client.post("/api/emergency-stop/engage", headers=auth).json() == {"active": True}
    assert client.get("/api/emergency-stop", headers=auth).json() == {"active": True}
    with pytest.raises(ScopeError, match="Emergency stop"):
        authorise_operation(session, wsobj, "192.168.56.2", user_id=1, operation="test")
    client.post("/api/emergency-stop/release", headers=auth)
    assert authorise_operation(session, wsobj, "192.168.56.2", user_id=1, operation="test").allowed


def test_out_of_scope_operation_is_refused_and_logged(client, auth, session):
    ws = mkws(client, auth)
    wsobj = session.get(Workspace, ws["id"])
    with pytest.raises(ScopeError):
        authorise_operation(session, wsobj, "evil.example.org", user_id=1, operation="dns")
    last = session.query(AuditLog).order_by(AuditLog.id.desc()).first()
    assert last.action == "operation.blocked" and last.outcome == "denied"


# ---------- audit log ----------
def test_audit_chain_detects_tampering(client, auth, session):
    ws = mkws(client, auth)
    client.post(f"/api/workspaces/{ws['id']}/targets", json=target(), headers=auth)
    assert audit.verify_chain(session) == (True, None)
    row = session.query(AuditLog).filter(AuditLog.action == "target.registered").one()
    row.detail = "cidr 8.8.8.0/24"
    session.commit()
    ok, bad = audit.verify_chain(session)
    assert not ok and bad == row.id


def test_audit_chain_detects_deletion(client, auth, session):
    ws = mkws(client, auth)
    client.post(f"/api/workspaces/{ws['id']}/targets", json=target(), headers=auth)
    rows = session.query(AuditLog).order_by(AuditLog.id).all()
    session.delete(rows[-2])
    session.commit()
    assert audit.verify_chain(session)[0] is False


def test_audit_detail_is_truncated(session):
    e = audit.record(session, "x", detail="A" * 50_000)
    assert len(e.detail) == audit.MAX_DETAIL
    assert audit.verify_chain(session)[0]


def test_audit_survives_reload_and_timestamps_are_utc(client, auth, session):
    mkws(client, auth)
    session.expire_all()
    assert audit.verify_chain(session)[0]
    row = session.query(AuditLog).first()
    assert row.created_at.tzinfo is not None and row.created_at.utcoffset().total_seconds() == 0


def test_api_timestamps_carry_timezone(client, auth):
    ws = mkws(client, auth)
    assert ws["created_at"].endswith(("Z", "+00:00"))
    for e in client.get(f"/api/workspaces/{ws['id']}/audit", headers=auth).json():
        assert e["created_at"].endswith(("Z", "+00:00"))
    for e in client.get("/api/dashboard", headers=auth).json()["recent_activity"]:
        assert e["time"].endswith(("Z", "+00:00"))


def test_login_events_are_audited(client, auth, session):
    client.post("/api/auth/login", data={"username": "analyst", "password": "nope"})
    last = session.query(AuditLog).filter(AuditLog.action == "auth.login").order_by(AuditLog.id.desc()).first()
    assert last.outcome == "denied"
    assert "nope" not in last.detail      # passwords are never logged


# ---------- dashboard / misc ----------
def test_dashboard(client, auth):
    ws = mkws(client, auth)
    client.post(f"/api/workspaces/{ws['id']}/targets", json=target(), headers=auth)
    client.post(f"/api/workspaces/{ws['id']}/targets", json=target("example.com"), headers=auth)
    d = client.get("/api/dashboard", headers=auth).json()
    assert d["workspaces"] == 1 and d["targets"] == {"total": 2, "by_kind": {"cidr": 1, "domain": 1}}
    assert d["audit"]["chain_intact"] is True and "first_bad_entry" not in d["audit"]
    assert any(a["action"] == "target.registered" for a in d["recent_activity"])
    assert d["emergency_stop"] is False


def test_health_checks_database(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_security_headers(client, auth):
    r = client.get("/api/dashboard", headers=auth)
    assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["Cache-Control"] == "no-store"


def test_oversized_inputs_rejected(client, auth):
    ws = mkws(client, auth)
    assert client.post("/api/workspaces", json={"name": "x" * 500}, headers=auth).status_code == 422
    assert client.post(f"/api/workspaces/{ws['id']}/scope-check", json={"candidate": "a" * 5000}, headers=auth).status_code == 422
