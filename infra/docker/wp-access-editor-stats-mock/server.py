#!/usr/bin/env python3
"""Interactive Map of Florida, Majestic Support, AFS Analytics and Audio Editor & Recorder.

LOT_PRODUCT: florida | majestic | afs | audio
LOT_MODE:    vuln | patched | other (no such plugin)
             | inactive (audio: affected release, action not registered)
             | backport (audio: affected release number, action checks permission)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "audio")
MODE = os.environ.get("LOT_MODE", "patched")

# slug, readme title, affected release, fixed release
PLUGINS = {
    "florida": ("interactive-map-of-florida", "Interactive Regional Map of Florida", "1.0", "3.1.4"),
    "majestic": ("majestic-support", "Majestic Support", "1.1.0", "1.1.1"),
    "afs": ("addfreestats", "AFS Analytics", "4.21", "4.22"),
    "audio": ("audio-editor-recorder", "Audio Editor & Recorder", "2.2.1", "2.2.4"),
}
SLUG, TITLE, OLD, NEW = PLUGINS[PRODUCT]
VERSION = NEW if MODE == "patched" else OLD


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
        if MODE != "other" and self.path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            return self._send(200, "\ufeff=== %s ===\r\nStable tag: %s\r\n" % (TITLE, VERSION), "text/plain")
        if self.path == "/":
            return self._send(200, "<html><body>mock</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if PRODUCT == "audio" and form.get("action") == ["updatepostaudio"] and MODE not in ("other", "inactive"):
            if MODE == "vuln":
                return self._send(200, "1")
            return self._send(403, '{"success":false,"data":{"message":"Invalid nonce"}}', "application/json")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
