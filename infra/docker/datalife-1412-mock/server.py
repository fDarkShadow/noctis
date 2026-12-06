#!/usr/bin/env python3
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("DLE_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        path = self.path.split("?")[0]
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if path not in ("/engine/preview.php", "/datalife/engine/preview.php"):
            return self._send(404, "Not found")
        val = parse_qs(raw).get("catlist[0]", [""])[0]
        out = ""
        # Vulnerable 9.7: catlist[] reaches preg_replace(/e); a quote+paren
        # breakout evaluates `||print(A*B);//`.
        if VULN_MODE:
            m = re.search(r"'\)\|\|print\((\d+)\*(\d+)\);//", val)
            if m:
                out = str(int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body>" + out + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
