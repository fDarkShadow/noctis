#!/usr/bin/env python3
"""rclone rc server and serve webdav, as observed on the real 1.73.x / 1.75.x binaries."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("RCLONE_MODE", "patched") == "vuln"
# rc | rc-auth (--rc-user) | webdav | webdav-auth | other
VARIANT = os.environ.get("RCLONE_VARIANT", "rc")


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        if VARIANT == "other":
            return "nginx"
        if VARIANT.startswith("webdav"):
            return "rclone/v1.75.1" if VULN_MODE else "rclone/v1.75.2"
        return "rclone/v1.73.4" if VULN_MODE else "rclone/v1.73.5"

    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if code == 401:
            self.send_header("Www-Authenticate", 'Basic realm=""')
        self.end_headers()
        self.wfile.write(body)

    def _drain(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_POST(self):
        self._drain()
        if VARIANT == "other":
            return self._send(200, "{}", "application/json")
        if VARIANT.endswith("-auth"):
            return self._send(401, "401 Unauthorized")
        method = self.path.lstrip("/")
        open_methods = ["rc/noop", "core/version"] + (["options/set"] if VULN_MODE else [])
        if VARIANT != "rc" or method not in open_methods + ["config/listremotes", "options/set"]:
            return self._send(404, "Not Found")
        if method in open_methods:
            return self._send(200, "{}\n", "application/json")
        msg = 'authentication must be set up on the rc server to use "%s" or the --rc-no-auth flag must be in use' % method
        self._send(403, json.dumps({"error": msg, "path": method, "status": 403}, indent="\t"), "application/json")

    def do_PROPFIND(self):
        self._drain()
        if VARIANT == "other":
            return self._send(207 if self.path == "/" else 404, "<D:multistatus/>", "text/xml")
        if VARIANT.endswith("-auth"):
            return self._send(401, "401 Unauthorized")
        if VARIANT != "webdav":
            return self._send(404, "Not Found")
        if ".." in self.path.split("/"):
            return self._send(404, "Not Found") if VULN_MODE else self._send(400, "Bad Request")
        self._send(207, '<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"/>', "text/xml; charset=utf-8")

    def do_GET(self):
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
