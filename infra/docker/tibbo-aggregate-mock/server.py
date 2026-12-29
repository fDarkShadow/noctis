#!/usr/bin/env python3
"""Tibbo AggreGate Network Manager /cwmp/happyaxis.jsp (CVE-2025-34156).

Page layout from the Apache Axis 1.4 happyaxis.jsp. Modes: vuln, patched (page removed), other (an
Axis page of another product), catchall (every URL returns the page)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AGGREGATE_MODE", "patched")


def page(home):
    return ("<html><head><title>Axis Happiness Page</title></head><body>"
            "<h2>Axis Happiness Page</h2><h2>Examining System Properties</h2><UL><pre>"
            "java.version=1.8.0_202\n"
            "user.dir=%s\n"
            "java.class.path=%s/lib/server.jar\n"
            "</pre></UL></body></html>" % (home, home))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        hit = self.path == "/cwmp/happyaxis.jsp"
        if MODE == "catchall":
            return self._send(200, page("/opt/AggreGate"))
        if hit and MODE == "vuln":
            return self._send(200, page("/opt/AggreGate"))
        if hit and MODE == "other":
            return self._send(200, page("/srv/soap-gateway"))
        self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
