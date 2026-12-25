#!/usr/bin/env python3
"""Frontend File Manager bulk deletion action (CVE-2023-7306).

MOCK_MODE: blocked (admin-ajax refused), catchall (every action answers success), other (no plugin)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPFM_DELETE_MODE", "patched")
ALT = os.environ.get("MOCK_MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def readme(self, name, version):
        return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (name, version), "text/plain")

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/nmedia-user-file-uploader/readme.txt" and ALT != "other":
            return self.readme("Frontend File Manager Plugin", "21.5" if MODE == "vuln" else "22.0")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = parse_qs(body)
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if ALT == "blocked":
            return self._send(403, "Forbidden")
        if "file_ids" in form or "file_ids[]" in form:
            return self._send(500, "the test must never delete")
        action = form.get("action", [""])[0]
        if action == "wpfm_delete_multiple_files" and MODE != "vuln" and ALT != "catchall":
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        if action == "wpfm_delete_multiple_files" or ALT == "catchall":
            return self._send(200, json.dumps({"success": True, "data": {
                "message": "0 File(s) removed successfully.\n\n", "user_files": []}}, separators=(",", ":")), "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
