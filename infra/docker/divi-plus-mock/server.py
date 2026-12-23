#!/usr/bin/env python3
"""Mock of the Divi Plus svg-animator route for noctis."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DIVI_MODE", "patched")  # vuln, vuln_plain, patched, other, catchall


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    PASSWD = '{"html":"root:x:0:0:root:\\/root:\\/bin\\/bash\\n"}'

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if MODE == "catchall":  # answers passwd whatever is asked
            self._send(200, self.PASSWD, "application/json")
            return
        route = "/elicus/v1/dipl-modules/svg-animator"
        pretty = url.path == "/wp-json" + route
        plain = url.path == "/" and q.get("rest_route") == [route]
        if MODE == "other" or not (pretty or plain) or (MODE == "vuln_plain") != plain:
            self._send(404, '{"code":"rest_no_route"}', "application/json")
            return
        if MODE == "patched":
            self._send(401, '{"code":"rest_forbidden"}', "application/json")
        elif q.get("svg_image") == ["/etc/passwd"]:
            self._send(200, self.PASSWD, "application/json")
        else:
            self._send(200, '{"html":false}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
