#!/usr/bin/env python3
"""DB Broadcast Mozart FM transmitter web interface, /main0.php?m= reflection."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln | patched | login (main0.php asks for a login) | other (another device echoing m)
MODE = os.environ.get("MOZART_MODE", "patched")

FRONT = "<title>Mozart</title><h1>FM TRANSMITTER</h1><p>MACHINE MODEL</p>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, "<title>Router</title>\n" if MODE == "other" else FRONT)
        if url.path != "/main0.php":
            return self._send(404, "Not found")
        if MODE == "login":
            return self._send(302, "", [("Location", "/")])
        value = parse_qs(url.query).get("m", [""])[0]
        if MODE == "patched":
            value = html.escape(value)
        self._send(200, '<input type="hidden" name="m" value="%s">\n' % value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
