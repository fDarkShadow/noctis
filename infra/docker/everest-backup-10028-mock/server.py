#!/usr/bin/env python3
"""Everest Backup status exposure mock (CVE-2024-10028).

EVEREST_MODE: vuln (finished backup), idle (empty status), readme (status endpoint blocked), patched (2.2.14),
catchall (every file of the backup folder gives the same status), other (another plugin's readme).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EVEREST_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/wp-content/plugins/everest-backup/readme.txt":
            title = "Other Plugin" if MODE == "other" else "Everest Backup - WordPress Cloud Backup, Migration, Restore & Cloning Plugin"
            version = "2.2.14" if MODE == "patched" else "2.2.13"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n")
        folder = "/wp-content/ebwp-backups/"
        done = json.dumps({"status": "done", "progress": 100, "data": {"result": {
            "zipurl": "http://mock.invalid/wp-content/ebwp-backups/ebwp-mock-1-mock.ebwp"}}}).replace("/", "\\/")
        if path.startswith(folder) and MODE == "catchall":
            return self._send(200, done, "application/json")
        if path == folder + "sse.php":
            if MODE in ("vuln", "other"):
                return self._send(200, done, "application/json")
            if MODE == "idle":
                return self._send(200, "{}", "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
