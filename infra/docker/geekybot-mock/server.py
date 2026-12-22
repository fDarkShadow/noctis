#!/usr/bin/env python3
"""GeekyBot AJAX mock: GKY_MODE vuln (1.2.2) / patched (1.2.3) / other (plugin absent)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GKY_MODE", "patched")
PREFIX = os.environ.get("GKY_MODE_PREFIX", "")
HIDE_README = os.environ.get("GKY_MODE_HIDE_README") == "1"
README = "=== GeekyBot - AI Chatbot ===\nContributors: noctis\nStable tag: {}\n\nChatbot.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE != "other" and not HIDE_README and self.path == PREFIX + "/wp-content/plugins/geeky-bot/readme.txt":
            return self._send(200, README.format("1.2.2" if MODE == "vuln" else "1.2.3"), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "other" or form.get("action") != "geekybot_frontendajax":
            return self._send(400, "0")
        if form.get("task") != "geekybotLoadMoreProducts":
            return self._send(200, "Not Allowed!")
        if MODE == "patched":
            return self._send(403, '{"success":false,"data":"Security check Failed"}', "application/json")
        if os.environ.get("GKY_MODE_DISPLAY_ERRORS") == "1":
            return self._send(200, "<b>Fatal error</b>: Call to undefined method GEEKYBOTthemesModel::" + form.get("functionName", "") + "()")
        self._send(500, "<p>There has been a critical error on this website.</p>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
