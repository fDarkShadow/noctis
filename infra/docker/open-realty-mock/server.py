#!/usr/bin/env python3
"""Open-Realty select_users_template local file inclusion mock (no CVE).

OPENREALTY_MODE
  vuln      Linux host: the traversal returns the passwd file
  vuln_win  Windows host: the traversal returns win.ini
  patched   select_users_template is ignored
  blanket   honeypot: every POST returns passwd-like content
OPENREALTY_DIR  install folder, default "/open-realty"; other paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENREALTY_MODE", "patched")
DIR = os.environ.get("OPENREALTY_DIR", "/open-realty").rstrip("/")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n"
HOME = '<html><head><meta name="Generator" content="Open-Realty" /></head><body><h1>Listings</h1></body></html>'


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
        if urlsplit(self.path).path == DIR + "/index.php":
            return self._send(200, HOME)
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        if urlsplit(self.path).path != DIR + "/index.php":
            return self._send(404, "Not found")
        tpl = unquote((parse_qs(raw, keep_blank_values=True, encoding="latin-1").get("select_users_template") or [""])[0]).split("\x00")[0].lower()
        if MODE == "blanket":
            return self._send(200, HOME + PASSWD)
        if MODE == "vuln" and tpl.endswith("/etc/passwd"):
            return self._send(200, HOME + PASSWD)
        if MODE == "vuln_win" and tpl.endswith("/windows/win.ini"):
            return self._send(200, HOME + WININI)
        self._send(200, HOME)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
