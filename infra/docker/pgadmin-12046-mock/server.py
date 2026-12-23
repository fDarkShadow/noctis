#!/usr/bin/env python3
"""pgAdmin 4 mock (CVE-2026-12046), replies copied from dpage/pgadmin4 9.15 and 9.16.

PGADMIN_MODE: vuln (9.15, close route open), vuln_prefix (served under /pgadmin4), vuln_csrf (9.15 but the
close request is refused 400, version fallback), patched (9.16), patched_backport (9.15 assets, fixed route),
vuln_form (7.4 server-rendered login form), other (a different application under the same title-less paths).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PGADMIN_MODE", "patched")
PREFIX = "/pgadmin4" if MODE == "vuln_prefix" else ""
VER = "91600" if MODE == "patched" else "70400" if MODE == "vuln_form" else "91500"
SESSION = "pga4_session=4f0d2f3e-1111-2222-3333-abcdefabcdef!c2lnbmF0dXJl="
TOKEN = "IjVmMDYyODlk.aMFkLQ.c2lnbmF0dXJl"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        p = urlsplit(self.path).path
        return p[len(PREFIX):] if p.startswith(PREFIX) else None

    def _redirect(self, path):
        self._send(302, "Redirecting...", headers={"Location": PREFIX + "/login?next=" + path})

    def do_GET(self):
        path = self._path()
        if MODE == "other":
            return self._send(200, '<title>Login</title><a href="/a.css?ver=91500">x</a>')
        if path == "/login":
            page = ('<html><head><title>pgAdmin 4</title><link href="%s/static/js/generated/style.css?ver=%s">'
                    '</head><body><script>window.renderSecurityPage({"csrfToken": "%s"})</script></body></html>'
                    % (PREFIX, VER, TOKEN))
            if MODE == "vuln_form":
                page = ('<html><head><title>pgAdmin 4</title><link href="/static/style.css?ver=%s"></head><body>'
                        '<form><input id="csrf_token" name="csrf_token" type="hidden" value="%s"></form></body></html>'
                        % (VER, TOKEN))
            return self._send(200, page, headers={
                "Set-Cookie": SESSION + "; HttpOnly; Path=/; SameSite=Lax"})
        if path == "/browser/":
            return self._redirect(path)
        self._send(404, "Not Found")

    def do_DELETE(self):
        path = self._path()
        if path is None or not re.fullmatch(r"/sqleditor/close/[0-9]+", path):
            return self._send(404, "Not Found")
        if SESSION not in (self.headers.get("Cookie") or "") or self.headers.get("X-pgA-CSRFToken") != TOKEN:
            return self._send(401, '{"success":0}', "application/json")
        if MODE == "vuln_csrf":
            return self._send(400, "The CSRF session token is missing.")
        if MODE in ("vuln", "vuln_prefix", "vuln_form"):
            return self._send(200, '{"success":1,"errormsg":"","info":"","result":null,"data":{"status":true}}',
                              "application/json")
        self._redirect(path)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
