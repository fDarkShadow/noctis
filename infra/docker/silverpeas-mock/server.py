#!/usr/bin/env python3
"""Silverpeas login page mock for CVE-2024-36042.

MOCK_MODE: vuln (6.3.4), patched (6.3.5), newer (6.4.10), other (another login page with the same fingerprints).
"""
import os

from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != "/silverpeas/defaultLogin.jsp":
            return self._send(404, "Not found")
        v = {"vuln": "634", "patched": "635", "newer": "6410", "other": "634"}[MODE]
        head = "".join('<script src="/silverpeas/util/javaScript/%s.%s.js"></script>' % (n, v)
                       for n in ("jquery/jquery-3.6.0.min", "silverpeas", "silverpeas-i18n"))
        action = "/login" if MODE == "other" else "/silverpeas/AuthenticationServlet"
        self._send(200, "<html><head>" + head + '<link href="/silverpeas/style.css"/></head><body><form action="'
                   + action + '" method="post"></form></body></html>', "text/html")


if __name__ == "__main__":
    serve(Handler, Server)
