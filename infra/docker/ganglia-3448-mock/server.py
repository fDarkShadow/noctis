#!/usr/bin/env python3
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("GANGLIA_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path != "/graph.php":
            return self._send(404, "Not found")
        g = parse_qs(u.query).get("g", [""])[0]
        out = ""
        # Vulnerable 3.5.0: text after the first comma is eval()ed as extra
        # arguments of the report function; "print A+B" prints the sum.
        if VULN_MODE and "," in g:
            m = re.fullmatch(r"\w+,print (\d+)\+(\d+)", g)
            if m:
                out = str(int(m.group(1)) + int(m.group(2)))
        self._send(200, out + "\x89PNG\r\n\x1a\n", "image/png")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
