#!/usr/bin/env python3
"""Gogs attachment upload mock (CVE-2026-25242). Modes: vuln, vuln_brand (renamed instance), patched, other (not Gogs)."""
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("GOGS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        if self.path.split("?")[0] != "/user/login":
            return self._send(404, "Not found")
        author = "Gitea" if MODE == "other" else "Gogs"
        self._send(200, '<html><head><meta name="author" content="%s" />\n<meta name="_csrf" content="%s" />'
                        '<title>Sign In - %s</title></head></html>' % (author, TOKEN, author))

    def do_POST(self):
        self._body()
        if self.path != "/issues/attachments":
            return self._send(404, "Not found")
        if self.headers.get("X-CSRF-Token") != TOKEN:
            return self._send(400, "Bad Request: no CSRF token present", "text/plain")
        if MODE == "patched":
            return self._send(302, "", headers=[("Location", "/user/login")])
        author = "Gitea" if MODE == "other" else "Gogs"
        name = "Acme Code" if MODE == "vuln_brand" else author
        self._send(500, '<html><head><meta name="author" content="%s" />'
                        "<title>Internal Server Error - %s</title></head></html>" % (author, name))


TOKEN = secrets.token_urlsafe(24) + ":1797972203515854879"


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
