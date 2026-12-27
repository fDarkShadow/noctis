#!/usr/bin/env python3
"""Academy LMS quiz_answers route: open in vuln, refused when patched; MOCK_MODE=catchall returns [] everywhere."""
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

    def do_GET(self):
        route = parse_qs(urlsplit(self.path).query).get("rest_route", [""])[0]
        if MODE == "catchall":
            return self._send(200, "[]", "application/json")
        if route == "/academy/v1":
            return self._send(200, r'{"namespace":"academy\/v1","routes":{"\/academy\/v1":{},"\/academy\/v1\/quiz_answers":{}}}', "application/json")
        if route.startswith("/academy/v1/quiz_answers/"):
            if MODE == "vuln":
                return self._send(200, "[]", "application/json")
            return self._send(401, '{"code":"rest_forbidden_context","message":"Sorry, you are not allowed to get quiz answer.","data":{"status":401}}', "application/json")
        return self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
