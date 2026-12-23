#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("FUXA_MODE", "patched") == "vuln"
# "nosecurity": security disabled. "other": another Express application.
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        secure = "false" if VARIANT == "nosecurity" else "true"
        if self.path == "/api/settings" and VARIANT != "other":
            self._send(200, '{"version":1.4,"webcamSnapShotsDir":"/fuxa/_webcam_snapshots","secureEnabled":%s}' % secure,
                       "application/json")
        elif self.path.startswith("/snapshots/") and not VULN and secure == "true":
            self._send(401, "")
        else:
            self._send(404, "<!DOCTYPE html>\n<pre>Cannot GET %s</pre>\n" % self.path)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
