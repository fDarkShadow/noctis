#!/usr/bin/env python3
"""WordPress + Eventin mock for CVE-2025-49321 (image proxy reflected XSS).

EPI_MODE  vuln: /?action=proxy_image&url=data:... returns the data; patched / blocked: 404;
          reflect: a search-like page that only quotes the url value inside its own markup
EPI_BODY  readme.txt body
EPI_PREFIX optional directory of the application
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EPI_MODE", "patched")
BODY = os.environ.get("EPI_BODY", "")
PREFIX = os.environ.get("EPI_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        url = query.get("url", [""])[0]
        if parts.path == PREFIX + "/wp-content/plugins/wp-event-solution/readme.txt":
            self._send(200, BODY, "text/plain")
        elif parts.path == PREFIX + "/" and query.get("action") == ["proxy_image"]:
            if MODE == "vuln" and url.startswith("data://") and url.endswith(".jpg"):
                self._send(200, url.split(",", 1)[1] + "<!DOCTYPE html><html></html>")
            elif MODE == "reflect":
                self._send(200, "<html><body>You asked for " + url + "</body></html>")
            else:
                self._send(404, "Not found")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
