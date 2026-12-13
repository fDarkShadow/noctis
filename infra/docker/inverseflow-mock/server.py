#!/usr/bin/env python3
"""InverseFlow 2.4 help desk mock — ticketview.php 'email' parameter reflected.

INVERSEFLOW_MODE: vuln (echoed raw), patched (HTML-encoded), noform (not InverseFlow,
echoes everything raw). The app may live under /inverseflow.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("INVERSEFLOW_MODE", "patched")

LOGIN = (
    "<!DOCTYPE html><html><head><title>InverseFlow Help Desk User Login</title></head><body>"
    '<form action="login.php" method="post"><input name="username"/></form>'
    "<p>&copy; InverseFlow. All Rights Reserved</p></body></html>"
)


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if path.startswith("/inverseflow/"):
            path = path[len("/inverseflow"):]
        get = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        term = get.get("email", "")
        if MODE == "noform":
            return self._send(200, "<html><body>%s</body></html>" % term)
        if path == "/login.php":
            return self._send(200, LOGIN)
        if path == "/ticketview.php":
            shown = term if MODE == "vuln" else esc(term)
            return self._send(200, "<html><head><title>InverseFlow Ticket</title></head><body>"
                                   '<input type="hidden" name="email" value="%s"/></body></html>' % shown)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
