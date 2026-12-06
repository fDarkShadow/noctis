#!/usr/bin/env python3
"""HomeSeer HS2 mock: unknown-page URIs are logged and /elog prints them.

HOMESEER_MODE=vuln    -> log entries printed raw (CVE-2011-4836)
HOMESEER_MODE=patched -> log entries HTML-escaped
HOMESEER_BANNER=other -> not HomeSeer (Server: nginx) but logs raw: product gate keeps it clean
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("HOMESEER_MODE", "patched") == "vuln"
SERVER = "nginx" if os.environ.get("HOMESEER_BANNER") == "other" else "HomeSeer"
LOG = []


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1]
        if raw == "/elog":
            rows = "".join("<tr><td>%s</td></tr>" % (e if VULN else html.escape(e)) for e in LOG)
            self._send(200, "<html><body><h1>Event Log</h1><table>%s</table></body></html>" % rows)
        elif raw == "/":
            self._send(200, "<html><body>HomeSeer</body></html>")
        else:
            LOG.append("Web Server Error: unknown page " + raw)
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
