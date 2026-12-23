#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("WPMF_MODE", "patched") == "vuln"
# connected: a cloud storage is configured (the file read only works then)
CONNECTED = os.environ.get("WPMF_CONNECTED", "1") == "1"
PREFIX = os.environ.get("WPMF_PREFIX", "")
OTHER = os.environ.get("WPMF_VARIANT", "") == "other"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _catchall(self):
        # Honeypot: the same passwd file for any request.
        if os.environ.get("WPMF_VARIANT") == "catchall":
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self._send(200, PASSWD)
            return True
        return False

    def do_GET(self):
        if self._catchall():
            return
        u = urlsplit(self.path)
        if u.path == PREFIX + "/wp-content/plugins/wp-media-folder-addon/readme.txt":
            name = "Another Gallery Addon" if OTHER else "WP Media Folder Addon"
            ver = "4.1.6" if VULN else "4.1.7"
            return self._send(200, f"=== {name} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n* Fix\n")
        self._send(404, "Not found")

    def do_POST(self):
        if self._catchall():
            return
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        u = urlsplit(self.path)
        action = form.get("action", [""])[0]
        if u.path != PREFIX + "/wp-admin/admin-ajax.php" or action not in ("wpmf_nextcloud_get_content", "wpmf_owncloud_get_content") or OTHER:
            return self._send(400, "0")
        if VULN and CONNECTED and form.get("url", [""])[0] == "file:///etc/passwd":
            return self._send(200, PASSWD, "application/octet-stream")
        self._send(200, "")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
