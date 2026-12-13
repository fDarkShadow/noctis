#!/usr/bin/env python3
"""WordPress FoxyPress mock — Inventory.csv served without authentication.

FOXY_MODE:
  vuln     dialog.htm and Inventory.csv are served.
  patched  dialog.htm is served, Inventory.csv answers 404.
  echo     honeypot answering every plugin-folder request with the CSV header (the absent-file control rejects it).
FOXY_DIR  install folder, default "/blog".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FOXY_MODE", "patched")
DIR = os.environ.get("FOXY_DIR", "/blog")
BASE = DIR + "/wp-content/plugins/foxypress/"
DIALOG = ("<html><head><title>x</title></head><body><h2>>FoxyPress Plugin<</h2>"
          "<a href=\"http://www.foxy-press.com/forum\">/foxypress/forum<</a>"
          "<script>FoxyPressDialog.insert()</script></body></html>")
CSV = ('"Item Code","Item Name","Item Description","Item Category","Subscription Start Date"\n'
       '"A1","Mug","Blue mug","Kitchen","0"\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if not path.startswith(BASE):
            return self._send(404, "Not Found")
        if path == BASE + "dialog.htm":
            return self._send(200, DIALOG)
        if MODE == "echo":
            return self._send(200, CSV, "text/csv")
        if path == BASE + "Inventory.csv" and MODE == "vuln":
            return self._send(200, CSV, "text/csv")
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
