#!/usr/bin/env python3
"""D-Link DIR-825 mock — CVE-2019-9126 (unauthenticated WPS PIN in
/router_info.xml?section=wps).

DIR825_PIN_MODE=vuln      the endpoint returns the WPS PIN to anyone.
DIR825_PIN_MODE=patched   the endpoint answers "Illegal File access".
DIR825_PIN_MODE=catchall  every path answers the PIN (honeypot): the feed's
                          random-path control must drop it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("DIR825_PIN_MODE", "patched")
WPS = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<router_info><wps>"
       "<enable>1</enable><pin>12345670</pin></wps></router_info>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        wps = parse_qs(url.query).get("section") == ["wps"]
        if MODE == "catchall":
            self._send(200, WPS)
        elif url.path == "/router_info.xml" and wps:
            if MODE == "vuln":
                self._send(200, WPS)
            else:
                self._send(200, "Illegal File access\n", "text/plain")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>\n", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
