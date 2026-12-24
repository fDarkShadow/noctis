#!/usr/bin/env python3
"""/wp-content/themes/grandrestaurant/style.css. GRANDRESTAURANT_MODE: vuln | patched | other"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GRANDRESTAURANT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/wp-content/themes/grandrestaurant/style.css":
            return self._send(404, "Not found")
        version = "7.0.1" if MODE == "patched" else "7.0"
        head = "/*\nTheme Name: Another Theme" if MODE == "other" else "/*\nTheme Name: Grand Restaurant"
        self._send(200, head + "\nVersion: " + version + "\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
