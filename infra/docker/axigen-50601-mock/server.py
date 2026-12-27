#!/usr/bin/env python3
"""Axigen WebMail mock for the _h parameter check (CVE-2024-50601).

AXIGEN_MODE: vuln (any _h gets the login page, as 10.5.28 does), patched (an _h that is not alphanumeric gets 400,
as 10.5.29 does), other (an unrelated server that answers every query).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AXIGEN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Axigen-Webmail" if MODE != "other" else "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return self.server_version

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/":
            return self._send(404, "Not found")
        key = parse_qs(url.query).get("_h", [""])[0]
        if MODE == "patched" and key and not key.isalnum():
            return self._send(400, "<html><title>400 Bad Request</title></html>")
        title = "Axigen WebMail" if MODE != "other" else "Welcome"
        version = "10528" if MODE == "vuln" else "10529"
        self._send(200, f'<html><head><title>{title}</title>'
                        f'<link rel="StyleSheet" href="css/style_ajax.css?v={version}"></head></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
