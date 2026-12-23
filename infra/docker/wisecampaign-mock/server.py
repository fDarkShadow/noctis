#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve
from urllib.parse import parse_qs, urlsplit

# vuln: 1.1.16; patched: 1.1.17 (401); inactive: plugin absent; catch_all: every route answers 200.
MODE = os.environ.get("WISECAMPAIGN_MODE", "patched")
NO_ROUTE = '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}'
FORBIDDEN = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'
ROUTES = {"/wise-campaign-plugin/v1/setting": '{"enabled":false}',
          "/wisecampaign-plugin-theme/v1/setting": '{"selected_banner":false}'}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        route = parse_qs(urlsplit(self.path).query).get("rest_route", [""])[0]
        if MODE == "catch_all":
            return self._send(200, '{"enabled":false}', "application/json")
        if MODE == "inactive" or route not in ROUTES:
            return self._send(404, NO_ROUTE, "application/json")
        if MODE != "vuln":
            return self._send(401, FORBIDDEN, "application/json")
        self._send(200, ROUTES[route], "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
