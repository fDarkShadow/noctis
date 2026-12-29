#!/usr/bin/env python3
"""FreeWeight.Net Web Reports Viewer callback (CVE-2025-43952). Modelled on the public proof of concept, not on the
real product.

FREEWEIGHT_MODE: vuln | patched (session id encoded) | catchall (no product marker, repeats every request) |
other (another IntraWeb application) | json (reflects in a JSON reply).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("FREEWEIGHT_MODE", "patched")
SID = "0a1b2c3d4e5f"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        sid = parse_qs(url.query).get("IW_SessionID_", [""])[0]
        if MODE == "catchall":
            self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
        elif url.path == "/":
            name = "OtherReports" if MODE == "other" else "FreeWeighNetWebReportsViewer"
            self._send(200, "<html><head><title>Login</title></head></html>",
                       headers=[("Set-Cookie", f"IW_{name}={SID}; path=/")])
        elif url.path == "/$/callback":
            if MODE == "json":
                self._send(200, '{"session": "%s"}' % sid, "application/json")
            else:
                if MODE == "patched":
                    sid = html.escape(sid)
                self._send(200, f"<html><body>Invalid session: {sid}</body></html>")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
