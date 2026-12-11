#!/usr/bin/env python3
# Inductive Automation Ignition gateway status-page mock (version check).
#   GET /main/web/status/                      -> 302 + JSESSIONID, Server: Jetty
#   GET /main/web/status/;jsessionid=<id>?0    -> status page with the gateway version
# IGNITION_VERSION: version shown (vuln image 7.7.2, patched image 7.7.4).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("IGNITION_VERSION", "7.7.4")
SID = "1f3k9a2b7c8d4e5f6g7h"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Jetty(8.1.15.v20140411)")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/main/web/status/":
            self._send(302, "", {"Location": "/main/web/status/;jsessionid=%s?0" % SID,
                                 "Set-Cookie": "JSESSIONID=%s; Path=/; HttpOnly" % SID})
        elif self.path.startswith("/main/web/status/;jsessionid="):
            self._send(200, (
                "<html><head><title>Ignition Gateway</title></head><body>"
                "<table><tr><td class=\"label\">Ignition Gateway</td>"
                "<td class=\"detail\">%s (b2014102708)</td></tr></table>"
                "<div id=\"footer\">Ignition by Inductive Automation</div></body></html>" % VERSION))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
