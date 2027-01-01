#!/usr/bin/env python3
"""LXD REST API as an untrusted client sees it (CVE-2025-54291).

LXD_MODE=vuln|patched. LXD_FLAVOR: "" (LXD 5.21), "5.0" (older message) or "incus".
Replies copied from LXD 5.0.2 and Incus 6.0.4 servers and from the LXD 5.21.4 source.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LXD_MODE", "patched") == "vuln"
FLAVOR = os.environ.get("LXD_FLAVOR", "")


def error(code, message):
    return code, {"type": "error", "status": "", "status_code": 0, "operation": "", "error_code": code,
                  "error": message, "metadata": None}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        project = parse_qs(url.query).get("project", ["default"])[0]
        if url.path == "/1.0":
            code, body = 200, {"type": "sync", "status": "Success", "status_code": 200, "metadata": {
                "api_extensions": ["projects"], "api_status": "stable", "api_version": "1.0", "auth": "untrusted"}}
        elif url.path != "/1.0/images":
            code, body = error(404, "not found")
        elif project == "default":
            code, body = 200, {"type": "sync", "status": "Success", "status_code": 200, "metadata": []}
        elif FLAVOR == "incus":
            code, body = error(400, "Unauthenticated image queries are only possible against the default project")
        elif not VULN:
            code, body = error(404, "not found")
        elif FLAVOR == "5.0":
            code, body = error(404, "Check if project has images: fetch project: Project not found")
        else:
            code, body = error(404, "fetch project: Project not found")
        data = (json.dumps(body, separators=(",", ":")) + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
