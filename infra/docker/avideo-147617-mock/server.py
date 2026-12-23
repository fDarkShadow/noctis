#!/usr/bin/env python3
"""AVideo mock for CVE-2026-147617.

AVIDEO147617_MODE: vuln (29.8.0, no channelInfo.json.php) | patched (29.9.0).
AVIDEO147617_VARIANT: "other" (not AVideo: every script redirects to a login page),
"missing" (nothing installed: every path is 404).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote

from mocklib import serve

VULN = os.environ.get("AVIDEO147617_MODE", "patched") == "vuln"
VARIANT = os.environ.get("AVIDEO147617_VARIANT", "")
FOLDER = "/plugin/Live/view/Live_restreams/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(302, "", location="/login?next=" + quote(self.path, safe=""))
        if VARIANT != "missing" and self.path == FOLDER + "getLiveKey.json.php":
            here = "http://" + (self.headers.get("Host") or "mock") + self.path
            return self._send(302, "", location="/user?redirectUri=" + quote(here, safe="") + "&comebackhere=1")
        if VARIANT != "missing" and not VULN and self.path == FOLDER + "channelInfo.json.php":
            return self._send(403, '{"error":true,"msg":"You cannot do this","forbiddenPage":true}', "application/json")
        return self._send(404, "<h1>Not Found</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
