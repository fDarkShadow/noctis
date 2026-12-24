#!/usr/bin/env python3
"""TBEA TLogger mock (CVE-2025-13294, CVE-2025-15681). Modes: vuln, patched, echo (reflects the query),
catchall (same page for every path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TLOGGER_MODE", "patched")


MAIN = ('<html><head><title>TBEA Communication Box</title></head><body>'
        '<a href="/action/Logout">Logout</a></body></html>')
LOGIN = ('<html><head><title>TBEA Communication Box</title></head><body><form>'
         '<input type="password" name="pwd"></form><script>/* logout */</script></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        rows = '[{"DATE_TIME":"2026-01-01","CAPACITY":12.5},{"DATE_TIME":"2026-01-02","CAPACITY":13.1}]'
        if MODE == "catchall":
            self._send(200, MAIN)
        elif path == "/index.asp" and MODE in ("vuln", "patched"):
            self._send(200, MAIN if MODE == "vuln" else LOGIN)
        elif path != "/action/DayCapacity":
            self._send(404, "Not found")
        elif MODE == "echo":
            self._send(200, "bad date: " + query, "text/plain")
        elif MODE == "vuln" and "OR+1%3d1%3b--" in query:
            self._send(200, rows, "application/json")
        else:
            self._send(200, "[]", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
