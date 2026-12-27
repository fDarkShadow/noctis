#!/usr/bin/env python3
"""ipTIME A2004 /login/hostinfo.cgi and hostinfo2.cgi (CVE-2024-54763, CVE-2024-54764). IPTIME_MODE=vuln answers without
a session, anything else refuses. MODEL: model name. CASE=echo: catch-all that reflects the path."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("IPTIME_MODE", "patched") == "vuln"
MODEL = os.environ.get("MODEL", "ipTIME A2004")
CASE = os.environ.get("CASE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if CASE == "echo":
            return self._send(200, "<html>You asked for %s on an ipTIME A2004</html>" % self.path, "text/html")
        replies = {"/login/hostinfo.cgi": MODEL + "\n",
                   "/login/hostinfo2.cgi": "product_name=%s\nsystem_type=wireless_concurrent\n"
                                           "lanwan_slide_switch=no\niux=1\n" % MODEL}
        if self.path not in replies:
            return self._send(404, "Not found")
        if not VULN:
            return self._send(401, "Unauthorized")
        return self._send(200, replies[self.path])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
