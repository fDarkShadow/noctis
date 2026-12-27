#!/usr/bin/env python3
"""WordPress + VOD Infomaniak upload callback (CVE-2024-33571).

VODI_MODE: vuln echoes the posted body of /?vod_page=callback as HTML whatever the key is; patched answers
"bad key"; blocked answers 403 on the callback with a vulnerable readme (version fallback); echo reflects every
POST on every path (catch-all server); absent has no plugin.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VODI_MODE", "patched")
VERSION = "1.5.7" if MODE == "patched" else "1.5.6"
README = f"=== Plugin Name ===\nContributors: Infomaniak Network\nPlugin Name: Vod Infomaniak\nStable tag: {VERSION}\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "absent" and self.path == "/wp-content/plugins/vod-infomaniak/readme.txt":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        posted = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        callback = parse_qs(url.query).get("vod_page") == ["callback"]
        if MODE == "echo" or (MODE == "vuln" and callback):
            self._send(200, posted)
        elif callback and MODE == "patched":
            self._send(200, "bad key")
        elif callback and MODE == "blocked":
            self._send(403, "Forbidden")
        else:
            self._send(200, "<!DOCTYPE html><html><body>home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
