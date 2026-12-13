#!/usr/bin/env python3
"""Bugs Online help.asp mock. BUGS_MODE: vuln (stype injected into a UNION query), patched (parameter escaped),
echo (reflects stype in every page -> control suppresses)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("BUGS_MODE", "patched")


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
        if u.path != "/help.asp":
            return self._send(404, "Not found")
        stype = (parse_qs(u.query).get("stype") or [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>Help: %s</body></html>" % stype)
        m = re.search(r"'\s*union\s+select\s+1,2,'([^']+)'\s+from\s+tblusers", stype, re.I)
        if MODE == "vuln" and m:
            return self._send(200, "<html><body>Help topics<br>%s<br></body></html>" % m.group(1))
        self._send(200, "<html><body>Help topics</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
