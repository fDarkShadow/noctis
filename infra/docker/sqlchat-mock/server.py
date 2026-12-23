#!/usr/bin/env python3
# Mock of the SQL Chat web application.
# SQLCHAT_MODE: vuln | patched (API requires a session) | other
import json, os, re, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SQLCHAT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        title = "Admin console" if MODE == "other" else "SQL Chat - Chat-based SQL Client and Editor for the next decade"
        if self.path == "/":
            return self._send(200, f"<html><head><title>{title}</title></head></html>", "text/html")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self._body()
        if self.path != "/api/connection/test":
            return self._send(404, "Not found", "text/plain")
        if MODE == "patched":
            return self._send(401, '{"message":"Unauthorized"}')
        c = json.loads(body)["connection"]
        self._send(400, json.dumps({"message": f"connect ECONNREFUSED {c['host']}:{c['port']}", "code": "ECONNREFUSED"}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
