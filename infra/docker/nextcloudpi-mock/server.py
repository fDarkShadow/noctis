#!/usr/bin/env python3
# NextcloudPi web panel (CVE-2024-30247). Modes: vuln (1.53.0 Apache rule: only "/" asks for the password),
# patched (1.53.1: every path asks), activate (first boot: /index.php redirects), other (catch-all page).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NEXTCLOUDPI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        self._send(401, "Unauthorized", headers=[("WWW-Authenticate", 'Basic realm="ncp-web login"')])

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><head><title>NextCloudPi</title></head><body>Welcome</body></html>")
        if MODE == "patched" or self.path in ("/", "/wizard/"):
            return self._auth()
        if self.path != "/index.php":
            return self._send(404, "Not found")
        if MODE == "activate":
            return self._send(302, "", headers=[("Location", "/activate")])
        self._send(200, "<!DOCTYPE html><html><head><title>NextCloudPi Panel</title></head><body>"
                        "<a id=versionlink>v1.53.0</a><div id=\"config-btn\"></div></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
