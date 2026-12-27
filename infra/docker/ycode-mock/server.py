#!/usr/bin/env python3
# Ycode builder API (vuln: fails open without a session, patched: 1.43.0 asks for one).
# YCODE_MODE=other is not Ycode, open_other answers 200 data to anything but is not Ycode,
# unconfigured is a fresh install.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("YCODE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<html><title>Welcome</title></html>", "text/html")
        elif MODE == "open_other":
            self._send(200, '{"data":[]}', "application/json")
        elif self.path == "/ycode/api/setup/status":
            configured = "false" if MODE == "unconfigured" else "true"
            self._send(200, '{"is_configured":%s,"is_setup_complete":%s,"is_vercel":false}' % (configured, configured), "application/json")
        elif self.path == "/ycode/api/folders":
            if MODE == "vuln":
                self._send(200, '{"data":[]}', "application/json")
            elif MODE == "unconfigured":
                self._send(500, '{"error":"Supabase not configured"}', "application/json")
            else:
                self._send(401, '{"error":"Not authenticated"}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
