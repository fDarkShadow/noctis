#!/usr/bin/env python3
# wandb/openui share endpoints (CVE-2024-10649), replies taken from the real server with an S3 test double.
# OPENUI_MODE: vuln passes an anonymous read to the storage, patched asks for a login.
# OPENUI_VARIANT: nostorage = no S3 credentials (500); denied = credentials without list right (403); other = another API that also answers NoSuchKey.
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OPENUI_MODE", "patched")
VARIANT = os.environ.get("OPENUI_VARIANT", "")
TITLE = "Object Gateway" if VARIANT == "other" else "OpenUI API"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, obj):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/openapi.json":
            return self.reply(200, {"openapi": "3.1.0", "info": {"title": TITLE, "version": "0.1.0"},
                                    "paths": {"/v1/share/{id}": {}}})
        if not self.path.startswith("/v1/share/"):
            return self.reply(404, {"detail": "Not Found"})
        if MODE != "vuln":
            return self.reply(401, {"error": {"code": "api_error", "message": "Login required to use OpenUI"}})
        if VARIANT == "nostorage":
            return self.reply(500, {"error": {"code": "internal_error", "message": "Internal Server Error: Unable to locate credentials"}})
        if VARIANT == "denied":
            return self.reply(403, {"error": {"code": "AccessDenied", "message": "Access Denied"}})
        self.reply(404, {"error": {"code": "NoSuchKey", "message": "The specified key does not exist."}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
