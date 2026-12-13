#!/usr/bin/env python3
"""WoltLab Burning Board hilfsmittel.php mock. WBB_MODE: vuln (UNION in katid returns the hex literal decoded),
patched (katid cast), echo (page prints the raw query string -> hex stays undecoded, no token)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("WBB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/wbb2/hilfsmittel.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % q)
        m = re.search(r"UNION/\*\*/SELECT/\*\*/1,2,0x([0-9a-fA-F]+),", q, re.I)
        if MODE == "vuln" and "'" in q and m:
            return self._send(200, "<html><body>Hilfsmittel<br>%s<br></body></html>" % bytes.fromhex(m.group(1)).decode("latin-1"))
        self._send(200, "<html><body>Hilfsmittel</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
