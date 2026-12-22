#!/usr/bin/env python3
# Dalfox REST server mock (/health, /swagger/doc.json, /scan) for CVE-2026-45088.
# DALFOX_MODE: vuln (custom-payload-file honoured), patched, apikey (401 everywhere), other.
import hashlib
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("DALFOX_MODE", "patched")
SCANS = {}  # sid -> time at which the scan is finished


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = (json.dumps(obj, separators=(",", ":")) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _guard(self):
        if MODE == "apikey":
            self._send(401, {"code": 401, "msg": "Unauthorized: Invalid or missing API Key", "data": None})
            return True
        if MODE == "other":
            self._send(200, {"status": "ok"})
            return True
        return False

    def do_GET(self):
        if self._guard():
            return
        if self.path == "/health":
            self._send(200, {"code": 200, "msg": "ok", "data": None})
        elif self.path == "/swagger/doc.json":
            self._send(200, {"swagger": "2.0", "info": {"title": "Dalfox API", "version": "1.0"}})
        elif self.path.startswith("/scan/") and self.path[6:] in SCANS:
            state = "finish" if time.time() >= SCANS[self.path[6:]] else "scanning"
            self._send(200, {"code": 200, "msg": state, "data": None})
        else:
            self._send(404, {"code": 404, "msg": "Scan ID not found", "data": None})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if self._guard():
            return
        if self.path != "/scan":
            self._send(404, {"message": "Not Found"})
            return
        try:
            opts = json.loads(raw).get("options", {})
        except ValueError:
            self._send(500, {"code": 500, "msg": "Parameter Bind error", "data": None})
            return
        sid = hashlib.sha256(raw + str(time.time()).encode()).hexdigest()
        # Four delayed payload requests when the custom payload is honoured.
        slow = MODE == "vuln" and opts.get("custom-payload-file")
        SCANS[sid] = time.time() + (4 * opts.get("delay", 0) / 1000 if slow else 0)
        self._send(200, {"code": 200, "msg": sid, "data": None})

    def do_DELETE(self):
        if self._guard():
            return
        if SCANS.pop(self.path[6:], None) is None:
            self._send(404, {"code": 404, "msg": "Scan ID not found", "data": None})
        else:
            self._send(200, {"code": 200, "msg": "Scan deleted successfully", "data": None})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
