#!/usr/bin/env python3
"""MedDream PACS Premium modifyAeTitle.php (CVE-2025-54852) and modifyAnonymize.php (CVE-2025-55071),
reply shapes from TALOS-2025-2260 / 2259.

MEDDREAM_MODE: vuln | patched (value encoded) | catchall (repeats every request) | other (same tag, other message).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MEDDREAM_MODE", "patched")
PAGES = {
    "/Pacs/modifyAeTitle.php": ("title", "<u>{}</u> not found in database!"),
    "/Pacs/modifyAnonymize.php": ("name", "<u>Anonymization template: {}</u> not found in database!"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
            return
        if url.path not in PAGES:
            self._send(404, "Not Found")
            return
        param, message = PAGES[url.path]
        value = parse_qs(url.query).get(param, [""])[0]
        if MODE == "other":
            self._send(200, f"<h3>No such entry: <u>{value}</u></h3>")
            return
        if MODE != "vuln":
            value = html.escape(value)
        self._send(200, "<body><div class=\"contentBody\"><h3><font color=red>"
                   + message.format(value) + "</font></h3></div></body>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
