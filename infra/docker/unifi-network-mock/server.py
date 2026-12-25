#!/usr/bin/env python3
"""UniFi Network mock for CVE-2026-22557. Modes: vuln, patched, noportal (affected, no custom portal),
everywhere (fixed version, the version file for any page)."""
import json
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("UNIFI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/status":
            version = "10.1.85" if MODE in ("vuln", "noportal") else "10.1.89"
            meta = {"rc": "ok", "up": True, "server_version": version}
            self._send(200, json.dumps({"meta": meta, "data": []}), "application/json")
        elif url.path == "/guest/s/default/wechat/sign" and MODE != "noportal":
            page = parse_qs(url.query).get("page_error", [""])[0]
            if MODE == "everywhere" or (MODE == "vuln" and page == "../../../../.version"):
                self._send(200, "10.1.85.0-g4284b71a4\n")
            else:
                self._send(200, "<html><body>Sign in failed</body></html>", "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
