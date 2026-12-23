#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("GRAV_DEBUG_MODE", "patched")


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
        if self.path == "/":
            return self._send(200, '<html><head><meta name="generator" content="GravCMS"></head></html>')
        if self.path == "/__clockwork/latest":
            record = '{"id":"1","version":1,"type":"request","method":"GET","uri":"/","log":[%s],"updateToken":"x"}'
            if MODE == "vuln":
                return self._send(200, record % '{"message":"Grav v2.1.6 - PHP 8.3.6"}', "application/json")
            if MODE == "laravel":
                return self._send(200, record % '{"message":"Booting Illuminate"}', "application/json")
            return self._send(403, '{"message":"Debugger metadata requires authentication."}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
