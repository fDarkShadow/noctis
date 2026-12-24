#!/usr/bin/env python3
"""WordPress with King Addons for noctis. KING_VERSION sets the readme version; KING_MODE=other serves another plugin."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("KING_MODE", "patched")  # vuln, patched, other
UPLOAD = os.environ.get("KING_UPLOAD", "")  # "", accept, refuse, catchall (CVE-2025-6327)
NONCE = "0a1b2c3d4e"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if UPLOAD and self.path == "/":
            return self._send(200, '<html><a href="/contact/">Contact</a></html>', "text/html")
        if UPLOAD and self.path == "/contact/":
            ajax = "http:\\/\\/wp.example\\/wp-admin\\/admin-ajax.php"
            return self._send(200, '<html><script>var KingAddonsFormBuilderData = {"ajaxurl":"%s",'
                                   '"nonce":"%s"};</script></html>' % (ajax, NONCE), "text/html")
        base = os.environ.get("KING_BASE", "")
        if urlsplit(self.path).path == base + "/wp-content/plugins/king-addons/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "King Addons for Elementor"
            ver = os.environ.get("KING_VERSION") or ("51.1.35" if MODE == "patched" else "51.1.14")
            return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (name, ver))
        self._send(404, "Not found")

    def do_POST(self):
        """king_addons_upload_file. KING_UPLOAD: accept (no permission check), refuse (capability check),
        catchall (answers success to anything, even a wrong nonce)."""
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        if not UPLOAD or self.path != "/wp-admin/admin-ajax.php" or "king_addons_upload_file" not in body:
            return self._send(400, "0")
        ok = '{"success":true,"data":{"message":"File validation passed"}}'
        if UPLOAD == "catchall":
            return self._send(200, ok, "application/json")
        if "\r\n\r\n%s\r\n" % NONCE not in body:
            msg = "Security check failed."
        elif UPLOAD == "refuse":
            msg = "Insufficient permissions to upload files."
        elif "noctis-check" in body and 'filename="noctis.php"' in body:
            return self._send(200, ok, "application/json")
        else:
            msg = "No file was uploaded."
        self._send(200, '{"success":false,"data":{"message":"%s"}}' % msg, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
