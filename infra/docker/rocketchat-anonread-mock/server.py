#!/usr/bin/env python3
"""Rocket.Chat getRoomByTypeAndName called anonymously (CVE-2025-7974).

MOCK_MODE: vuln | patched (anonymous read on) | anon_off (default setting) | echo.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if MODE == "echo":
            return self._send(200, raw)
        if self.path != "/api/v1/method.callAnon/getRoomByTypeAndName":
            return self._send(404, "{}")
        try:
            call = json.loads(json.loads(raw)["message"])
            room_type = call["params"][0]
        except (ValueError, KeyError, IndexError, TypeError):
            return self._send(400, '{"success":false}')
        refused = MODE == "anon_off" or (MODE == "patched" and room_type != "c")
        error = "error-invalid-user" if refused else "error-invalid-room"
        result = {"msg": "result", "id": call["id"], "error": {
            "isClientSafe": True, "error": error,
            "details": {"method": "getRoomByTypeAndName"}, "errorType": "Meteor.Error"}}
        self._send(200, json.dumps(
            {"message": json.dumps(result, separators=(",", ":")), "success": True},
            separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
