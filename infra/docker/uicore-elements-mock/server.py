#!/usr/bin/env python3
"""WordPress REST route of the UiCore Elements plugin (1.3.0 open, 1.3.1 admin only)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln | patched | catchall (200 success on every POST, another application)
MODE = os.environ.get("UICORE_MODE", "patched")
# "1": no pretty permalinks, only ?rest_route= is served
PLAIN = os.environ.get("UICORE_PLAIN", "") == "1"
ROUTE = "/uielem/v1/prepare_template"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        fields = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace"))
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, '{"success":true}')
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if not PLAIN and url.path.startswith("/wp-json/"):
            route = url.path[len("/wp-json"):]
        if route != ROUTE:
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}')
        if MODE != "vuln":
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}')
        if fields.get("data") != ["[]"]:
            return self._send(500, '{"code":"internal_server_error"}')
        return self._send(200, '{"success":true,"template":[]}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
