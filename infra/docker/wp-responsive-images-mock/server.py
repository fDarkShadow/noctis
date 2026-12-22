#!/usr/bin/env python3
"""WordPress WP Responsive Images 1.0 mock (CVE-2026-1557).

WPRI_MODE=vuln: image_handler.php reads DOCUMENT_ROOT + src (status 403 for a
non-image, body still sent). windows: same, win.ini only. blocked: plugin
installed, traversal filtered (readme branch). patched: plugin removed, every
path 404. catchall: passwd for any image_handler request, no readme."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("WPRI_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        base = "/wp-content/plugins/wp-responsive-images/"
        if MODE == "catchall":
            return self._send(200, PASSWD)
        if MODE != "patched" and url.path == base + "readme.txt":
            return self._send(200, "=== WP Responsive Images ===\nContributors: stuartbates\nStable tag: 1.0\n")
        if MODE != "patched" and url.path == base + "image_handler.php":
            src = parse_qs(url.query).get("src", [""])[0]
            if MODE == "vuln" and src.endswith("/etc/passwd") and "noctis-absent" not in src:
                return self._send(403, PASSWD)
            if MODE == "windows" and src.endswith("/windows/win.ini"):
                return self._send(403, WININI)
            return self._send(404, "")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
