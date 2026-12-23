#!/usr/bin/env python3
"""BackupSheep WordPress plugin validate route (CVE-2026-101148).

BACKUPSHEEP_MODE:
  vuln      no integration code stored: an empty key is accepted
  patched   a code is stored: the empty key is refused
  catchall  a site answering every path with the same page (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BACKUPSHEEP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        route = query.get("rest_route", [url.path.replace("/wp-json", "", 1)])[0]
        if MODE == "catchall":
            return self._send(200, "<html>plugins backupsheep updraftplus</html>", "text/html")
        if route != "/backupsheep/updraftplus/validate":
            return self._send(404, '{"code":"rest_no_route"}')
        if MODE == "vuln" and query.get("key") == [""]:
            return self._send(200, '{"plugins":{"backupsheep":true,"updraftplus":true}}')
        return self._send(200, '{"validate_backupsheep_key":false}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
