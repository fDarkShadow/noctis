#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("YEEPDF_MODE", "patched")
PLUGINS = {
    "pdf-for-ninja-forms": "PDF for Ninja Forms + Drag and Drop Template Builder",
    "pdf-for-contact-form-7": "PDF for Contact Form 7 + Drag and Drop Template Builder",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        for slug, title in PLUGINS.items():
            if self.path == "/wp-content/plugins/%s/readme.txt" % slug:
                if MODE == "other":
                    title = "Another Plugin"
                version = "7.2.1" if MODE == "patched" else "7.2.0"
                self._send(200, "=== %s ===\nRequires at least: 5.0\nStable tag: %s\n" % (title, version))
                return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
