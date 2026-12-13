#!/usr/bin/env python3
"""phpMyAdmin setup mock — CVE-2011-4782 (host parameter printed unescaped in the setup overview).

PMA_MODE:
  vuln     the saved server host is printed raw in the overview notice "SSL (<host>)"
  patched  the host is passed through htmlspecialchars()
  echo     honeypot: every request prints every query/form value unescaped, no setup page
PMA_BASE: install directory ("" = web root, default "/phpmyadmin"); other paths answer 404.
Sessions are kept per phpMyAdmin cookie; the form needs the token the first page printed.
"""
import html
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PMA_MODE", "patched")
BASE = os.environ.get("PMA_BASE", "/phpmyadmin").rstrip("/")
SESSIONS = {}  # sid -> {"token": str, "hosts": [str]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "phpMyAdmin":
                return v
        return None

    def _handle(self, form):
        url = urlsplit(self.path)
        query = dict(parse_qsl(url.query, keep_blank_values=True))
        if MODE == "echo":
            vals = list(query.values()) + list(form.values())
            return self._send(200, "<html><body>%s</body></html>" % " ".join(vals))
        if url.path != BASE + "/setup/index.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        sid = self._sid()
        sess = SESSIONS.get(sid)
        if sess is None:
            sid = secrets.token_hex(16)
            sess = SESSIONS[sid] = {"token": secrets.token_hex(16), "hosts": []}
            cookie = [("Set-Cookie", "phpMyAdmin=%s; path=/; HttpOnly" % sid)]
        else:
            cookie = []
        if form:
            if form.get("token") == sess["token"] and query.get("page") == "servers":
                sess["hosts"].append(form.get("Servers-0-host", ""))
                return self._send(303, "", cookie + [("Location", "index.php")])
            return self._send(200, "<html><title>phpMyAdmin setup</title><body>Invalid token</body></html>", cookie)
        head = "<html><head><title>phpMyAdmin setup</title></head><body><h1>phpMyAdmin setup</h1>"
        if query.get("page") == "servers":
            return self._send(200, head + '<form method="post" action="?page=servers&amp;mode=add">'
                              '<input type="hidden" name="token" value="%s" /></form></body></html>' % sess["token"], cookie)
        notes = ""
        for i, host in enumerate(sess["hosts"], 1):
            name = host if MODE == "vuln" else html.escape(host)
            notes += "<div class=\"notice\"><h4>SSL (%s)</h4>You should use SSL connections.</div>" % name
        self._send(200, head + notes + "</body></html>", cookie)

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
