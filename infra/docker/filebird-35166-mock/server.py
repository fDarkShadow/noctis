#!/usr/bin/env python3
"""FileBird gallery route: open in vuln, refused when patched; MOCK_MODE=catchall answers the same everywhere."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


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

    def _route(self):
        q = parse_qs(urlsplit(self.path).query)
        return q.get("rest_route", [""])[0]

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, '{"html":""}', "application/json")
        return self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}', "application/json")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200, '{"html":""}', "application/json")
        if self._route() != "/filebird/v1/gutenberg-get-images":
            return self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}', "application/json")
        if MODE == "vuln":
            return self._send(200, '{"html":""}', "application/json")
        return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
