#!/usr/bin/env python3
# Mock of the GitLab REST API around CVE-2026-85706.
#   GITLAB_MODE=vuln        : POST .../repository/commits.json reaches the file handler unauthenticated.
#   GITLAB_MODE=patched     : authentication is required first (401).
#   GITLAB_MODE=no_projects : vulnerable build with no public project (nothing to probe).
#   GITLAB_MODE=other       : not GitLab, but answers the project path with unrelated JSON.
import json
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GITLAB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/api/v4/projects?") and MODE != "other":
            if MODE == "no_projects":
                return self._send(200, [])
            return self._send(200, [{"id": 7, "description": None, "name": "pub",
                                     "path_with_namespace": "root/pub"}])
        if MODE == "other":
            return self._send(200, {"status": "ok"})
        self._send(404, {"message": "404 Not Found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True)
        if MODE == "other":
            return self._send(400, {"error": "bad request"})
        if self.path != "/api/v4/projects/7/repository/commits.json":
            return self._send(401, {"message": "401 Unauthorized"})
        if MODE == "vuln" and "file.path" in form and not os.path.exists(form["file.path"][0]):
            return self._send(400, {"message": "400 Bad request - local file not present"})
        self._send(401, {"message": "401 Unauthorized"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
