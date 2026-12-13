#!/usr/bin/env python3
"""Tiki Wiki PATH_INFO XSS mock (CVE-2011-4454 / CVE-2011-4455).

TIKI_MODE: vuln (the request URL is printed unencoded in a form action) | patched (HTML-encoded) |
echo (honeypot: every path prints the request path unencoded, no Tiki marker)
TIKI_BASE: install base, default "" (web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TIKI_MODE", "patched")
BASE = os.environ.get("TIKI_BASE", "").rstrip("/")
SCRIPTS = ("tiki-index.php", "tiki-login_scr.php", "tiki-pagehistory.php", "tiki-admin_system.php")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            self._send(200, "<html><body>You requested %s</body></html>" % path)
            return
        script = next((s for s in SCRIPTS if path.startswith(BASE + "/" + s)), None)
        if script is None or path[len(BASE + "/" + script):][:1] not in ("", "/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        action = path if MODE == "vuln" else html.escape(path)
        self._send(200, "<html><head><meta name=\"generator\" content=\"Tiki Wiki CMS Groupware\">"
                        "</head><body><form action=\"%s\" method=\"post\"></form></body></html>" % action)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
