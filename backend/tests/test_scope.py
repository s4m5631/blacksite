import pytest

from app.models import Target
from app.scope import ScopeError, check_scope, extract_host, normalise_target


@pytest.mark.parametrize("raw,expected", [
    ("Example.COM.", ("domain", "example.com")),
    ("sub.example.co.uk", ("domain", "sub.example.co.uk")),
    ("192.168.56.10", ("ip", "192.168.56.10")),
    ("10.0.0.0/24", ("cidr", "10.0.0.0/24")),
    ("192.168.56.7/32", ("cidr", "192.168.56.7/32")),
    ("127.0.0.1", ("ip", "127.0.0.1")),
    ("::1", ("ip", "::1")),
    ("fd00::/120", ("cidr", "fd00::/120")),
])
def test_valid_targets(raw, expected):
    assert normalise_target(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "   ", "*.example.com", "example.com/path", "http://example.com", "localhost", "a b.com",
    "10.0.0.0/8", "0.0.0.0/0", "169.254.169.254", "224.0.0.1", "0.0.0.0", "10.0.0.5/24", "-bad-.com", "1.2.3.456",
    "ex@mple.com", "example.com\\evil", "a" * 64 + ".com", "bücher.de", "fd00::/64", "255.255.255.255",
])
def test_invalid_targets(raw):
    with pytest.raises(ScopeError):
        normalise_target(raw)


def T(i, kind, value):
    return Target(id=i, workspace_id=1, kind=kind, value=value, authorization_note="x", confirmed_by=1)


TARGETS = [T(1, "domain", "example.com"), T(2, "cidr", "192.168.56.0/24"), T(3, "ip", "10.1.1.1"), T(4, "cidr", "fd00::/120")]


@pytest.mark.parametrize("cand", [
    "example.com", "www.example.com", "https://a.b.example.com/x?y=1", "EXAMPLE.COM.", "example.com:8443",
    "192.168.56.77", "http://192.168.56.5:3000/login", "10.1.1.1", "[fd00::5]", "http://[fd00::5]:8080/", "fd00::7",
])
def test_in_scope(cand):
    assert check_scope(TARGETS, cand).allowed, cand


@pytest.mark.parametrize("cand", [
    "notexample.com", "example.com.evil.net", "xexample.com", "192.168.57.1", "10.1.1.2", "", "8.8.8.8",
    "fd00::200", "::ffff:192.168.56.5",
    # parser-differential / obfuscation attempts must fail closed
    "http://evil.com\\@example.com", "http://example.com\\@evil.com", "http://user@example.com", "example.com@evil.com",
    "http://example.com .evil.com", "example.com\r\nHost: evil.com", "example.com\x00.evil.com",
    "192.168.056.005", "0xC0A80505", "3232249861", "http://0300.0250.0.1", "ex%61mple.com", "//example.com",
])
def test_out_of_scope_fails_closed(cand):
    assert not check_scope(TARGETS, cand).allowed, cand


@pytest.mark.parametrize("cand,host", [
    ("HTTP://Example.com:80/a", "example.com"), ("[::1]", "::1"), ("http://[::1]:8080/x", "::1"),
    ("example.com.", "example.com"), ("192.168.56.5:22", "192.168.56.5"),
    ("http://evil.com\\@example.com", ""), ("a@b.com", ""), ("", ""),
])
def test_extract_host(cand, host):
    assert extract_host(cand) == host
