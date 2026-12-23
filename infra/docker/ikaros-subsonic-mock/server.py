#!/usr/bin/env python3
"""Mock of the Ikaros Subsonic API (CVE-2026-157915). Modes: vuln (1.2.6), patched (1.2.7), other
(another Subsonic server that accepts the request)."""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IKAROS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.path.startswith("/rest/getArtists?"):
            return self._send(404, "{}")
        kind = "navidrome" if MODE == "other" else "ikaros"
        if MODE == "patched":
            r = {"status": "failed", "version": "1.16.0", "type": kind, "error": {"code": 40, "message": "Wrong username or password"}}
        else:
            r = {"status": "ok", "version": "1.16.0", "type": kind, "artists": {"index": []}}
        self._send(200, json.dumps({"subsonic-response": r}, separators=(",", ":")))

if __name__ == "__main__":
    serve(Handler, HTTPServer)
