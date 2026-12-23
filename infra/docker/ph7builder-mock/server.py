#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("PH7_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, '{"software":{"name":"Other","version":"1"}}', "application/json")
        if u.path != "/api/main/info/":
            return self._send(404, "Not found")
        # The real application answers 500 without a language header.
        if not self.headers.get("Accept-Language"):
            return self._send(500)
        key = parse_qs(u.query).get("private_api_key", [""])[0]
        host = self.headers.get("Host", "")
        if MODE == "vuln" and key == "dev772277" and host == "localhost":
            return self._send(200, '{"software":{"name":"pH7Builder","url":"https:\\/\\/ph7builder.com",'
                              '"version":{"number":"17.9.0","build":"1"}}}', "application/json")
        self._send(403)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
