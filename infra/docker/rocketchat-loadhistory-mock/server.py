#!/usr/bin/env python3
# Rocket.Chat /api/v1/method.callAnon/livechat:loadHistory (CVE-2021-48022).
# RC_MODE: vuln | patched (3.13.2) | other | echo (reflects the request)
import os
import re
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "other" or self.path != "/api/v1/method.callAnon/livechat:loadHistory":
            return self._send(404, "Not Found")
        if MODE == "echo":
            return self._send(200, data, "application/json")
        call = json.loads(json.loads(data)["message"])
        result = {"msg": "result", "id": call["id"]}
        if MODE != "vuln":
            result["error"] = {"isClientSafe": True, "error": "invalid-visitor",
                               "reason": "Invalid Visitor", "errorType": "Meteor.Error"}
        compact = lambda o: json.dumps(o, separators=(",", ":"))
        self._send(200, compact({"message": compact(result), "success": True}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
