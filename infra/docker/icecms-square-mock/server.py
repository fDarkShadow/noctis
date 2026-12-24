#!/usr/bin/env python3
"""IceCMS mock for the /square routes (CVE-2025-22983, CVE-2025-22984). MOCK_MODE: vuln / vuln_root / vuln_numeric (list served only
on the numeric route) / patched /
catchall (answers every path with "false") / other (records without the IceCMS fields)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
JSON = "application/json"
RECORD = {"code": 200, "msg": "ok", "data": [{"id": 1, "sortClass": 1, "titlefontSize": None, "content": "hi",
                                              "loveNum": 0}]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct=JSON):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "false")
        path = self.path
        if MODE != "vuln_root":
            if not path.startswith("/api/"):
                return self._send(200, "<!doctype html><title>IceCMS</title>", "text/html")
            path = path[4:]
        listing = path.startswith("/square/getAllSquare/circle/")
        delete = path.startswith("/squareComment/DelectSquareById/")
        numeric = path.startswith("/square/getAllSquare/1/")
        if MODE == "patched" and listing:
            return self._send(400, {"code": 400, "msg": "bad parameter: squareId", "data": None})
        if MODE == "patched" and numeric:
            return self._send(401, {"code": 401, "msg": "unauthorized", "data": None})
        if MODE == "vuln_numeric" and numeric:
            return self._send(200, RECORD)
        if MODE == "other" and listing:
            return self._send(200, {"code": 200, "data": [{"id": 1, "title": "x", "likes": 2}]})
        if MODE == "patched" and delete:
            return self._send(401, {"code": 401, "msg": "unauthorized", "data": None})
        if MODE in ("vuln", "vuln_root") and listing:
            return self._send(200, RECORD)
        if MODE in ("vuln", "vuln_root") and delete:
            return self._send(200, "false")
        self._send(404, {"status": 404, "error": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
