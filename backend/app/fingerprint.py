"""Passive technology fingerprinting from one HTTP response (headers + HTML). No extra requests are made."""
import re

COOKIE_SIGNS = {"PHPSESSID": "PHP", "JSESSIONID": "Java servlet container", "ASP.NET_SessionId": "ASP.NET",
                "connect.sid": "Express (Node.js)", "laravel_session": "Laravel", "csrftoken": "Django (likely)",
                "_rails_session": "Ruby on Rails", "wordpress_logged_in": "WordPress"}
HEADER_SIGNS = {"cf-ray": "Cloudflare", "x-amz-cf-id": "Amazon CloudFront", "x-vercel-id": "Vercel",
                "x-drupal-cache": "Drupal", "x-generator": None, "x-aspnet-version": "ASP.NET"}


def _product(value: str) -> tuple[str, str | None]:
    m = re.match(r"\s*([A-Za-z][\w.\-]*)(?:/([\w.\-]+))?", value)
    return (m.group(1), m.group(2)) if m else (value.strip(), None)


def fingerprint(headers: list[tuple[str, str]], body: str) -> list[dict]:
    found: dict[str, dict] = {}

    def add(name, version=None, evidence=""):
        cur = found.get(name)
        if cur is None or (version and not cur.get("version")):
            found[name] = {"name": name, "version": version, "evidence": evidence}

    low = [(k.lower(), v) for k, v in headers]
    for k, v in low:
        if k == "server":
            n, ver = _product(v)
            add(n, ver, f"Server: {v}")
        elif k == "x-powered-by":
            n, ver = _product(v)
            add(n, ver, f"X-Powered-By: {v}")
        elif k == "set-cookie":
            cname = v.split("=", 1)[0].strip()
            for sign, tech in COOKIE_SIGNS.items():
                if cname == sign or cname.startswith(sign):
                    add(tech, None, f"cookie {cname}")
        elif k in HEADER_SIGNS:
            tech = HEADER_SIGNS[k] or _product(v)[0]
            add(tech, v if k == "x-aspnet-version" else None, f"{k}: {v}"[:120])
    head = body[:200_000]
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', head, re.I)
    if m:
        n, ver = _product(m.group(1).replace(" ", "/", 1) if re.search(r"\s[\d.]+$", m.group(1)) else m.group(1))
        add(n, ver, f"meta generator: {m.group(1)}")
    if "wp-content/" in head or "wp-includes/" in head:
        add("WordPress", None, "wp-content path in HTML")
    if "/_next/" in head or "__NEXT_DATA__" in head:
        add("Next.js", None, "Next.js asset path")
    m = re.search(r'ng-version=["\']([\d.]+)', head)
    if m:
        add("Angular", m.group(1), "ng-version attribute")
    for lib, pattern in (("jQuery", r"jquery[-.]?v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js"),
                         ("Bootstrap", r"bootstrap[-.@/]v?(\d+\.\d+(?:\.\d+)?)")):
        m = re.search(pattern, head, re.I)
        if m:
            add(lib, m.group(1), f"script/link reference: {m.group(0)}")
    return sorted(found.values(), key=lambda x: x["name"].lower())
