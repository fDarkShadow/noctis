#!/usr/bin/env python3
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("CLICK5_MODE", "patched") == "vuln"
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")
NS = "click5_%s_addon/API" % os.environ.get("CLICK5_NS", "ninja")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).replace("/", "\\/").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if VARIANT == "catchall":
            # Serves the index, then an empty list for any route, known or not: must stay clean.
            if route == "/" + NS:
                self._send(200, {"namespace": NS, "routes": {"post_notifications": {}}})
            else:
                self._send(200, [])
        elif url.path != PREFIX + "/" or VARIANT == "other":
            self._no_route()
        elif route == "/" + NS:
            self._send(200, {"namespace": NS, "routes": {
                "/" + NS + "/get_notifications": {"methods": ["GET"]},
                "/" + NS + "/post_notifications": {"methods": ["POST"]},
            }})
        elif route == "/" + NS + "/get_notifications":
            if VULN_MODE:
                self._send(200, [])
            else:
                self._send(401, {"code": "rest_forbidden", "data": {"status": 401}})
        else:
            self._no_route()

    def _no_route(self):
        self._send(404, {"code": "rest_no_route", "data": {"status": 404}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
