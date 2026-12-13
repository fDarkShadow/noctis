#!/usr/bin/env python3
"""TeamPass sources/downloadFile.php arbitrary file download mock (no CVE).

GET <dir>/index.php                         sets PHPSESSID (and KEY_PHPSESSID)
GET <dir>/sources/downloadFile.php?file=X   (dir: "", /teampass, /TeamPass)

TPDL_MODE
  vuln     with a PHPSESSID cookie, .htaccess is returned; any other name gives an empty 200
  patched  the file name is checked: "Hacking attempt..."
  blanket  honeypot: every request prints .htaccess directives
  nocookie vulnerable download, but index.php sets no session cookie (gate)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TPDL_MODE", "patched")
HTACCESS = "AddHandler php5-script .php\nOptions -Indexes\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, hdr=None, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (hdr or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        for b in ("/teampass", "/TeamPass"):
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path == "/index.php":
            hdr = [] if MODE == "nocookie" else [
                ("Set-Cookie", "PHPSESSID=abc123def456; path=/"),
                ("Set-Cookie", "KEY_PHPSESSID=k3y%2Fabc; path=/"),
            ]
            return self._send(200, "<html>TeamPass</html>", hdr)
        if path != "/sources/downloadFile.php":
            return self._send(404, "Not found")
        name = (parse_qs(u.query, keep_blank_values=True).get("file") or [""])[0]
        if MODE == "blanket":
            return self._send(200, HTACCESS, ct="application/octet-stream")
        if MODE == "patched":
            return self._send(200, "Hacking attempt...")
        if "PHPSESSID=" not in (self.headers.get("Cookie") or ""):
            return self._send(200, "Hacking attempt...")
        self._send(200, HTACCESS if name == ".htaccess" else "", ct="application/octet-stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
