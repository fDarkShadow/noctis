#!/usr/bin/env python3
"""WordPress with the Cookie-Script.com plugin (CVE-2025-49993).

CS_MODE: vuln (1.2.1, anonymous admin-ajax handlers), patched (1.2.2), subdir (vuln under /blog),
early (1.0.4: no settings handler, refused),
filtered (1.2.1 readme, admin-ajax.php answers 403), patched_filtered (1.2.2, same filter),
catchall (every POST answers 200 "0"), other (another plugin's readme at the same path).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CS_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
README = PREFIX + "/wp-content/plugins/cookie-script-com/readme.txt"
PATCHED = MODE in ("patched", "patched_filtered", "catchall")
TITLE = "Some Other Plugin" if MODE == "other" else "Cookie-Script.com"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == README:
            version = "1.2.2" if PATCHED else "1.0.4" if MODE == "early" else "1.2.1"
            self._send(200, "\ufeff=== %s ===\nStable tag: %s\n\n== Changelog ==\n" % (TITLE, version))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        action = parse_qs(form).get("action", [""])[0]
        if MODE == "catchall":
            return self._send(200, "0", "text/html")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE.endswith("filtered"):
            return self._send(403, "Forbidden")
        if not PATCHED and MODE not in ("other", "early") and action == "cookie_script_save_options":
            return self._send(200, "0", "text/html")
        self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
