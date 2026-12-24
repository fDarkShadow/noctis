#!/usr/bin/env python3
"""WordPress REST routes of AL Pack (CVE-2025-7664) and JS Archive List (CVE-2025-7670).

MOCK_MODE: vuln | patched | open (AL Pack route open to everybody) | ignore (cats ignored)
| echo (every request reflected). MOCK_PREFIX: subdirectory the site lives under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
TRUSTED = {"https://presslearn.co.kr", "https://qa.ledu.kr", "https://api.qa.ledu.kr"}
FORBIDDEN = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'
INVALID = '{"code":"invalid_key","message":"invalid key","data":{"status":400}}'
YEARS = '{"years":[{"year":"2025","posts":"1","permalink":"/?m=2025","expand":false}]}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = unquote(url.query)
        if MODE == "echo":
            return self._send(200, unquote(self.path) + " " + str(self.headers))
        if url.path != PREFIX + "/":
            return self._send(404, "{}")
        if self.command == "GET" and query.startswith("rest_route=/jalw/v1/archive&cats="):
            cats = query.split("cats=", 1)[1]
            if MODE == "ignore" or (MODE == "vuln" and cats == "0) OR (7331=7331"):
                return self._send(200, YEARS)
            return self._send(200, '{"years":[]}')
        if self.command == "POST" and query == "rest_route=/presslearn/v1/activate":
            if MODE == "open" or (MODE == "vuln" and self.headers.get("Origin") in TRUSTED):
                return self._send(400, INVALID)
            return self._send(401, FORBIDDEN)
        return self._send(404, "{}")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
