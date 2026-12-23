#!/usr/bin/env python3
"""WordPress with the Material Dashboard plugin. Modes (AMD_MODE): vuln (1.4.13 with its API page), noapi
(1.4.13, API page not reachable), patched (2.0.0: refuses "..", readme still says 1.4.13), echo (returns passwd
for every avatar request), other (WordPress without the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("AMD_MODE", "patched")
BASE = "/wp-content/plugins/material-dashboard/"
README = "=== Material Dashboard ===\nContributors: ho3einie,amatris\nStable tag: 1.4.13\nLicense: GPLv2 or later\n"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE != "other" and url.path == BASE + "readme.txt":
            return self._send(200, README, "text/plain")
        if MODE == "patched" and url.path == BASE + "assets/images/image-placeholder.svg":
            return self._send(200, "<svg xmlns='http://www.w3.org/2000/svg'/>", "image/svg+xml")
        query = parse_qs(url.query)
        avatar = query.get("_avatar", [""])[0]
        if url.path == "/" and query.get("pagename") == ["api"] and avatar and MODE in ("vuln", "patched", "echo"):
            if MODE == "patched" and ".." in avatar:
                return self._send(403, "")
            if MODE == "echo" or avatar.endswith("../etc/passwd"):
                return self._send(200, PASSWD, "text/html")
            return self._send(200, "<svg xmlns='http://www.w3.org/2000/svg'/>", "image/svg+xml")
        if url.path == "/":
            return self._send(200, "<html><title>Home</title></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
