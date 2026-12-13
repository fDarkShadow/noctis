#!/usr/bin/env python3
"""research_display.php mock. SERE_MODE: vuln (UNION ALL over 7 columns shows column 4 decoded), patched (ID cast),
echo (page prints the raw query string -> hex stays undecoded, no token)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote_plus
from mocklib import serve

MODE = os.environ.get("SERE_MODE", "patched")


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
        if u.path != "/research_display.php":
            return self._send(404, "Not found")
        q = unquote_plus(u.query)
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % q)
        m = re.search(r"UNiON ALL SELECT null,null,null,0x([0-9a-fA-F]+),null,null,null$", q)
        if MODE == "vuln" and m:
            return self._send(200, "<html><body>Research<br>%s<br></body></html>" % bytes.fromhex(m.group(1)).decode("latin-1"))
        self._send(200, "<html><body>Research</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
