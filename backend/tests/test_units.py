"""Unit tests for helpers: rules, redaction, fingerprinting, network validation, migrations."""
import ipaddress

import pytest
from sqlalchemy import create_engine, inspect, text

from app import migrate, rules, store
from app.fingerprint import fingerprint
from app.net import NetError, is_lab_address, parse_url, resolve_host


def test_rule_catalogue_is_consistent():
    assert len(rules.RULES) >= 40
    for r in rules.RULES.values():
        assert r.severity in rules.SEVERITY_WEIGHT and r.path_role in ("none", "foothold", "disclosure")
        assert 0 < r.confidence <= 100 and r.title and r.description and r.remediation and "." in r.id


def test_every_rule_used_by_modules_exists():
    import re
    from pathlib import Path
    src = "".join(p.read_text() for p in Path(rules.__file__).parent.glob("modules/*.py"))
    used = set(re.findall(r'"((?:headers|cookie|cors|http|transport|exposure|input|tls|dns|nmap)\.[a-z_.0-9]+)"', src))
    assert used and used <= set(rules.RULES), used - set(rules.RULES)


def test_risk_score_is_severity_times_confidence():
    assert rules.risk_score("critical", 100) == 10.0 and rules.risk_score("high", 50) == 4.0 and rules.risk_score("info", 0) == 0.0
    assert rules.risk_score("low", 250) == 3.0 and rules.risk_score("low", -5) == 0.0     # clamped


def test_redaction():
    assert store.redact_env("A=1\nSECRET_KEY = abc\nplain line") == "A=[REDACTED]\nSECRET_KEY = [REDACTED]\nplain line"
    assert store.redact_cookie("sid=abc123; Path=/; HttpOnly") == "sid=[REDACTED]; Path=/; HttpOnly"
    assert store.redact_cookie("sid=abc") == "sid=[REDACTED]"
    assert "\ufffd" in store.printable(b"ok\x00\x01bad") and store.printable(b"x" * 1000, 10) == "x" * 10


def test_fingerprint_headers_and_html():
    t = {x["name"]: x for x in fingerprint(
        [("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "PHP/8.1.2"), ("Set-Cookie", "JSESSIONID=1; Path=/"), ("CF-Ray", "abc")],
        '<meta name="generator" content="Drupal 10"><script src="/js/jquery-1.12.4.min.js"></script><div ng-version="17.1.0"></div>')}
    assert t["Apache"]["version"] == "2.4.41" and t["PHP"]["version"] == "8.1.2" and "Java servlet container" in t
    assert t["Cloudflare"] and t["jQuery"]["version"] == "1.12.4" and t["Angular"]["version"] == "17.1.0" and t["Drupal"]["version"] == "10"
    assert fingerprint([], "<html>nothing</html>") == []


@pytest.mark.parametrize("ip,lab", [("127.0.0.1", True), ("10.1.2.3", True), ("192.168.0.9", True), ("172.16.5.5", True), ("fd00::1", True),
                                    ("8.8.8.8", False), ("1.1.1.1", False), ("2606:4700::1111", False)])
def test_lab_address_detection(ip, lab):
    assert is_lab_address(ip) is lab


def test_parse_url_rules():
    assert parse_url("https://Example.com/a?b=1") == ("https", "example.com", 443, "/a?b=1")
    assert parse_url("http://127.0.0.1:8080") == ("http", "127.0.0.1", 8080, "/")
    for bad in ("ftp://x.com", "http://", "http://user@x.com/", "http://x.com\\@evil.com", "http://x.com:99999/", "javascript:alert(1)"):
        with pytest.raises(NetError):
            parse_url(bad)


def test_resolve_literal_ip_needs_no_dns():
    assert resolve_host("127.0.0.1", 1) == ["127.0.0.1"] and resolve_host("::1", 1) == ["::1"]


# ------------------------------------------------------------------------------------------------ migrations
def test_migrations_match_models_exactly(tmp_path):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    from app.db import Base
    eng = create_engine(f"sqlite:///{tmp_path}/m.db")
    assert migrate.upgrade(eng) == "0002"
    with eng.connect() as c:
        assert compare_metadata(MigrationContext.configure(c, opts={"compare_type": False}), Base.metadata) == []


def test_migration_is_idempotent(tmp_path):
    eng = create_engine(f"sqlite:///{tmp_path}/m.db")
    migrate.upgrade(eng)
    assert migrate.upgrade(eng) == "0002"


def test_v0_1_0_database_is_adopted_without_data_loss(tmp_path):
    """Simulate a database created by v0.1.0: baseline tables, no alembic_version, real data and a valid audit chain."""
    from alembic import command
    from sqlalchemy.orm import sessionmaker
    from app import audit
    eng = create_engine(f"sqlite:///{tmp_path}/legacy.db")
    with eng.begin() as conn:
        command.upgrade(migrate._config(conn), "0001")
        conn.execute(text("DROP TABLE alembic_version"))                   # v0.1.0 had no such table
        conn.execute(text("INSERT INTO users (id, username, password_hash, created_at) VALUES (1, 'old', 'x', '2026-12-18 10:00:00')"))
        conn.execute(text("INSERT INTO workspaces (id, owner_id, name, description, simulation_mode, max_rps, timeout_seconds, created_at) "
                          "VALUES (1, 1, 'Legacy', '', 1, 2.0, 10, '2026-12-18 10:00:00')"))
    S = sessionmaker(bind=eng, expire_on_commit=False)
    with S() as s:
        audit.record(s, "workspace.created", user_id=1, workspace_id=1, detail="Legacy")
    assert "alembic_version" not in inspect(eng).get_table_names()
    assert migrate.upgrade(eng) == "0002"
    with S() as s:
        assert s.execute(text("SELECT name, is_sample FROM workspaces")).one() == ("Legacy", 0)
        assert audit.verify_chain(s) == (True, None)
    assert {"scans", "assets", "findings", "reports"} <= set(inspect(eng).get_table_names())


def test_downgrade_path_exists(tmp_path):
    from alembic import command
    eng = create_engine(f"sqlite:///{tmp_path}/d.db")
    migrate.upgrade(eng)
    with eng.begin() as conn:
        command.downgrade(migrate._config(conn), "0001")
    assert "scans" not in inspect(eng).get_table_names() and "users" in inspect(eng).get_table_names()
