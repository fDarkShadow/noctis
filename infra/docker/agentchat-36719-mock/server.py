#!/usr/bin/env python3
"""AgentChat mock (CVE-2026-36719).

AGENTCHAT_MODE: vuln (record returned to anyone), patched (401 without a token),
nohash (record without the password field), other (another product answering 200 to everything).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AGENTCHAT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            self._send(200, {"status": "ok", "user_id": "1"})
        elif url.path != "/api/v1/user/info":
            self._send(404, {"detail": "Not Found"})
        elif MODE == "patched":
            self._send(401, {"detail": "Invalid authentication credentials"})
        else:
            user_id = parse_qs(url.query).get("user_id", [""])[0]
            record = {"user_id": user_id, "user_name": "admin", "user_email": None, "user_avatar": "",
                      "user_description": "", "delete": False, "create_time": "2026-01-01 00:00:00"}
            if MODE == "vuln":
                record["user_password"] = "0" * 64
            self._send(200, {"status_code": 200, "status_message": "SUCCESS", "data": record})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
