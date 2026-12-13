#!/usr/bin/env python3
"""OpenMediaVault web GUI mock. OMV_MODE: vuln (admin/openmediavault logs in over JSON-RPC, any service/params layout),
patched (that password is refused), acceptall (every login succeeds -> random-password control suppresses),
nobrand (start page is not OpenMediaVault, login would work: only the title gate stops it)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("OMV_MODE", "patched")
TITLE = b"Console" if MODE == "nobrand" else b"openmediavault Workbench"
INDEX = b"<html><head><title>" + TITLE + b"</title></head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/":
            return self._send(200, INDEX)
        self._send(404, b"Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/rpc.php":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        try:
            req = json.loads(self.rfile.read(n))
            p = req["params"]
            if isinstance(p, list):
                p = p[0]
            user, pw = p["username"], p["password"]
            svc = req["service"]
        except Exception:
            return self._send(200, b'{"response":null,"error":{"code":1,"message":"bad request"}}', "application/json")
        ok = MODE == "acceptall" or (MODE in ("vuln", "nobrand") and svc in ("Session", "Authentication") and user == "admin" and pw == "openmediavault")
        resp = {"response": {"authenticated": ok, "username": user if ok else ""}, "error": None}
        self._send(200, json.dumps(resp).encode(), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
