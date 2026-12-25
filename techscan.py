#!/usr/bin/env python3
"""
techscan - server, framework and CMS fingerprinting.

One request, then a verdict on what is probably running: web server from the
Server header and error pages, language and framework from headers, cookies
and URL shapes, CMS from generator tags and asset paths, and a note on every
version number it leaked.

No third-party dependencies: Python 3.8+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.request

UA = "Mozilla/5.0 (compatible; techscan/1.0; +authorised testing)"

COOKIES = {
    "PHPSESSID": ("PHP", "language"),
    "laravel_session": ("Laravel", "framework"),
    "XSRF-TOKEN": ("Laravel", "framework"),
    "JSESSIONID": ("Java / Servlet", "language"),
    "ASP.NET_SessionId": ("ASP.NET", "framework"),
    "ARRAffinity": ("Azure App Service", "platform"),
    "csrftoken": ("Django", "framework"),
    "sessionid": ("Django", "framework"),
    "__cf_bm": ("Cloudflare", "platform"),
    "_shopify_s": ("Shopify", "platform"),
    "wp-settings": ("WordPress", "cms"),
    "django_language": ("Django", "framework"),
    "_rails_session": ("Ruby on Rails", "framework"),
}

BODY_MARKERS = [
    ("wp-content", "WordPress", "cms"),
    ("wp-includes", "WordPress", "cms"),
    ('name="generator" content="WordPress', "WordPress", "cms"),
    ("/sites/default/files", "Drupal", "cms"),
    ('content="Drupal', "Drupal", "cms"),
    ("cdn.shopify.com", "Shopify", "platform"),
    ("_next/static", "Next.js", "framework"),
    ("__NEXT_DATA__", "Next.js", "framework"),
    ("data-reactroot", "React", "library"),
    ("ng-version=", "Angular", "library"),
    ("vue.js", "Vue.js", "library"),
    ("csrf-token", "Ruby on Rails", "framework"),
    ("X-Joomla", "Joomla", "cms"),
    ("/media/system/js/", "Joomla", "cms"),
    ("Magento", "Magento", "platform"),
]

SERVER_HINTS = [
    ("nginx", "nginx", "server"),
    ("apache", "Apache", "server"),
    ("iis", "Microsoft IIS", "server"),
    ("cloudflare", "Cloudflare", "platform"),
    ("gunicorn", "Gunicorn (Python WSGI)", "server"),
    ("uvicorn", "Uvicorn (Python ASGI)", "server"),
    ("openresty", "OpenResty", "server"),
    ("caddy", "Caddy", "server"),
    ("envoy", "Envoy", "platform"),
    ("vercel", "Vercel", "platform"),
    ("netlify", "Netlify", "platform"),
    ("github.com", "GitHub Pages / GitHub", "platform"),
]


def fetch(url: str, timeout: float) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
            body = resp.read(200000).decode("utf-8", "replace")
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, body
    except urllib.error.HTTPError as exc:
        body = exc.read(200000).decode("utf-8", "replace") if exc.fp else ""
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, headers, body


def scan(url: str, timeout: float) -> dict:
    status, headers, body = fetch(url, timeout)
    found: list[dict] = []

    def add(name: str, kind: str, evidence: str) -> None:
        if not any(f["name"] == name for f in found):
            found.append({"name": name, "kind": kind, "evidence": evidence})

    server = headers.get("server", "")
    for needle, name, kind in SERVER_HINTS:
        if needle in server.lower():
            add(name, kind, f"Server: {server}")
    powered = headers.get("x-powered-by", "")
    if powered:
        add(powered, "framework", "X-Powered-By header")

    cookie_header = headers.get("set-cookie", "")
    for cookie, (name, kind) in COOKIES.items():
        if cookie.lower() in cookie_header.lower():
            add(name, kind, f"cookie {cookie}")

    low = body.lower()
    for marker, name, kind in BODY_MARKERS:
        if marker.lower() in low:
            add(name, kind, f"page contains {marker!r}")

    generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if generator:
        add(generator.group(1), "generator", "meta generator tag")

    versions = []
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = headers.get(header, "")
        if re.search(r"\d+\.\d+", value):
            versions.append(f"{header}: {value}")
    return {"url": url, "status": status, "technologies": found, "version_disclosure": versions,
            "headers_of_interest": {k: headers[k] for k in ("server", "x-powered-by", "via", "cf-ray") if k in headers}}


def main() -> int:
    parser = argparse.ArgumentParser(description="Fingerprint the server, framework and CMS behind a URL.")
    parser.add_argument("-u", "--url", required=True, help="target URL")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    report = scan(args.url, args.timeout)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"Target: {report['url']}  (HTTP {report['status']})")
    print("-" * 78)
    if not report["technologies"]:
        print("nothing recognised: no header, cookie or page marker matched")
    for t in report["technologies"]:
        print(f"{t['name']:<32} {t['kind']:<10} {t['evidence']}")
    if report["version_disclosure"]:
        print("\nversion disclosure")
        for v in report["version_disclosure"]:
            print(f"  {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
