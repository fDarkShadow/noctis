#!/usr/bin/env python3
"""WordPress mock for Popup Builder, Outdoor, External Login and PGS Core (MOCK_PRODUCT)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "popupkit")
# vuln | patched | other (another site) | catchall (same page everywhere) | mssql | assets | libs
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PRODUCTS = {
    "popupkit": ("popup-builder-block", "Popup builder with Gamification", "", "2.1.3", "2.1.4"),
    "outdoor": ("outdoor", "Outdoor", "Contributors: maycorolbuche1\n", "1.3.2", "1.3.3"),
    "external-login": ("external-login", "External Login", "", "1.11.2", "1.11.3"),
    "pgs-core": ("pgs-core", "PGS Core", "", "5.8.0", "5.9.0"),
}
SLUG, TITLE, EXTRA, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
FIXED = MODE == "patched"
VERSION = FIXED_VERSION if FIXED else VULN_VERSION
INJECTABLE = MODE in ("vuln", "mssql")


def sleep_for(value, pattern):
    m = re.search(pattern, value)
    if m:
        time.sleep(min(int(m.group(1)), 10))
    return bool(m)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        u = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace")) if length else {}
        if MODE == "catchall":
            return self._send(200, f"<html>{TITLE} === {TITLE} === Stable tag: 1.0.0 loginform</html>")
        path = unquote(u.path)
        if PREFIX:
            if not path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            path = path[len(PREFIX):]
        if MODE == "other":
            return self._send(200 if path == "/" else 404, "<html><body>Another site</body></html>")
        query = parse_qs(u.query)

        if path == f"/wp-content/plugins/{SLUG}/readme.txt":
            if MODE in ("assets", "libs", "coregen"):
                return self._send(404, "Not found")
            return self._send(200, f"=== {TITLE} ===\n{EXTRA}Stable tag: {VERSION}\n", "text/plain")

        if PRODUCT == "popupkit" and query.get("rest_route") == ["/pbb/v1/popup/logs"] and self.command == "PUT":
            if FIXED:
                return self._send(401, json.dumps({"code": "rest_forbidden"}), "application/json")
            if INJECTABLE:
                sleep_for(query.get("id", [""])[0], r"SLEEP\((\d+)\)")
            return self._send(200, json.dumps({"status": "error", "message": "Log not found"}), "application/json")

        if PRODUCT == "outdoor" and self.command == "POST" and form.get("action_row") == ["edit"] and not FIXED:
            if INJECTABLE:
                sleep_for(form.get("id_row", [""])[0], r"SLEEP\((\d+)\)")
            return self._send(302, "", headers={"Location": f"http://mock{PREFIX}/wp-admin/admin.php"})

        if PRODUCT == "external-login" and path == "/wp-login.php" and self.command == "POST":
            login = form.get("log", [""])[0]
            if MODE == "vuln":
                sleep_for(login, r"pg_sleep\((\d+)\)")
            if MODE == "mssql" and "WAITFOR DELAY" in login:
                # the last CHAR() is the seconds digit of the 0:0:N delay
                last = re.findall(r"CHAR\((\d+)\)", login)
                if last:
                    time.sleep(max(0, min(int(last[-1]) - 48, 10)))
            return self._send(200, '<form name="loginform" id="loginform"><div id="login_error">not registered</div></form>')

        if PRODUCT == "pgs-core" and path == "/":
            base = f"{PREFIX}/wp-content/plugins/pgs-core"
            tags = f'<link href="{PREFIX}/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2">'
            if MODE == "assets":
                tags += (f'<link href="{base}/css/pgs-core.css?ver={VERSION}">'
                         f'<script src="{base}/js/pgs-core.js?ver={VERSION}"></script>')
            if MODE == "coregen":
                # assets without their own version inherit the WordPress version, known only from the generator
                tags = ('<meta name="generator" content="WordPress 5.8.1">'
                        f'<link href="{base}/css/pgs-core.css?ver=5.8.1"><script src="{base}/js/pgs-core.js?ver=5.8.1"></script>')
            if MODE == "libs":
                tags += (f'<link href="{base}/css/select2.min.css?ver=4.0.3">'
                         f'<script src="{base}/js/select2.min.js?ver=4.0.3"></script>'
                         f'<script src="{base}/js/jquery.magnific-popup.js?ver=1.1.0"></script>')
            return self._send(200, f"<html><head>{tags}</head><body>Shop</body></html>")

        if path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        return self._send(404, "Not found")

    do_GET = do_POST = do_PUT = _route


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
