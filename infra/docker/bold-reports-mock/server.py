#!/usr/bin/env python3
# Bold Data Hub logo endpoint mock (CVE-2026-65687).
# BOLD_MODE: vuln (path used as sent), patched (path rejected), other (unrelated application
# that answers every path with its own SVG).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("BOLD_MODE", "patched")
ICON = ('<svg width="16" height="11" viewBox="0 0 16 11" fill="none" xmlns="http://www.w3.org/2000/svg">\n'
        '<path d="M14.6666 1L5.49992 10.1667L1.33325 6" stroke="#9E77ED"/>\n</svg>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, '<svg xmlns="http://www.w3.org/2000/svg"></svg>', "image/svg+xml")
        if url.path != "/etlservice/images/logo":
            return self._send(404, "Not Found")
        name = parse_qs(url.query).get("imageName", [""])[0]
        if MODE == "patched" and ".." in name:
            return self._send(400, "Invalid path format in parameters.")
        if name.endswith("/etl/etlservice/wwwroot/css/images/Icon.svg"):
            return self._send(200, ICON, "image/svg+xml")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
