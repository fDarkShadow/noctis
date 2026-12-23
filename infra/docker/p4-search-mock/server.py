#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("P4_MODE", "patched")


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
        # modes: vuln | patched | anytoken (every token accepted) | otherapp (same API, not P4 Search)
        path = self.path.split("?")[0]
        if path == "/":
            title = "Admin console" if MODE == "otherapp" else "P4Search"
            self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        elif path == "/api/v1/config":
            token = self.headers.get("X-Auth-Token", "")
            ok = MODE == "anytoken" or (MODE in ("vuln", "otherapp") and token == "00000000-0000-0000-0000-000000000000")
            if ok:
                self._send(200, '{"status": {"code": 200, "message": "OK"}, "data": {"groups": [{"groupKey": "com.perforce.p4search.service"}]}}', "application/json")
            else:
                self._send(401, '{"status": {"code": 401, "message": "Unauthorized"}}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
