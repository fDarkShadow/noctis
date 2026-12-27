#!/usr/bin/env python3
"""WPAdverts contact reveal mock (CVE-2024-10108).

LOT_MODE: vuln (2.1.6) | patched (2.1.7: nonce check) | version (contact action translated, readme only)
          | other (no such plugin: admin-ajax answers 0)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE") or ("vuln" if os.environ.get("WPADVERTS_MODE") == "vuln" else "patched")
VERSION = "2.1.7" if MODE == "patched" else "2.1.6"
ERRORS = {"vuln": "Post with given ID does not exist.", "patched": "Invalid Nonce.", "version": "Annonce introuvable."}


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
        if MODE != "other" and urlsplit(self.path).path == "/wp-content/plugins/wpadverts/readme.txt":
            return self._send(200, "=== WPAdverts - Classifieds Plugin ===\nStable tag: %s\n" % VERSION, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "other" or form.get("action") != ["adverts_show_contact"]:
            return self._send(400, "0")
        self._send(200, '{"result":0,"error":"%s"}' % ERRORS[MODE])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
