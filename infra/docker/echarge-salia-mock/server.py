#!/usr/bin/env python3
"""eCharge Salia PLCC mock for CVE-2024-11666. /api follows the shape evcc reads. Modes: vuln (2.0.4),
patched (2.2.0), other (another device with a software_version)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SALIA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/api":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        model = "Other Box" if MODE == "other" else "Salia PLCC Slave"
        version = "2.2.0" if MODE == "patched" else "2.0.4"
        data = json.dumps({"device": {"modelname": model, "software_version": version}, "secc": {}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
