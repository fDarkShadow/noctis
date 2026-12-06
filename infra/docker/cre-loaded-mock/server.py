#!/usr/bin/env python3
"""CRE Loaded mock — CVE-2009-5076 / CVE-2009-5077 (admin PATH_INFO bypass).

vuln:     admin pages skip the login check when basename(PHP_SELF) is login.php
          or password_forgotten.php, and PHP_SELF carries PATH_INFO, so
          /admin/index.php/login.php renders the dashboard with no session.
          Plain /admin/index.php redirects to login.php.
patched:  every /admin/ URL except login.php redirects to login.php.
catchall: every path answers 200 with the dashboard (open panel / catch-all
          front end) — must not be reported.
Install dirs served: "" and "/cre".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CRE_MODE", "patched")
BASES = ("/cre", "")

DASH = (
    "<html><head><title>Loaded Commercial Open Source eCommerce</title></head><body>"
    "<h1>Administration</h1><a href=\"categories.php\">Catalog</a><a href=\"orders.php\">Orders</a>"
    "</body></html>"
)
LOGIN = (
    "<html><head><title>Loaded Commercial Open Source eCommerce</title></head><body>"
    "<form name=\"login\" method=\"post\"><input type=\"text\" name=\"email_address\">"
    "<input type=\"password\" name=\"password\"></form></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, DASH)
        base = next((b for b in BASES if b == "" or path == b or path.startswith(b + "/")), None)
        rel = path[len(base):]
        if not rel.startswith("/admin/"):
            return self._send(404, "Not found")
        script, _, info = rel[len("/admin/"):].partition(".php")
        if not script or "/" in script:
            return self._send(404, "Not found")
        script += ".php"
        if script in ("login.php", "password_forgotten.php") and not info:
            return self._send(200, LOGIN)
        if MODE == "vuln" and info.lstrip("/") in ("login.php", "password_forgotten.php") and script == "index.php":
            return self._send(200, DASH)
        if MODE == "vuln" and info.lstrip("/") in ("login.php", "password_forgotten.php"):
            return self._send(404, "Not found")  # unknown script name → not served
        self._send(302, "", {"Location": f"{base}/admin/login.php"})

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
