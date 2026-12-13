#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

PASSWD = "root:x:0:100:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mode = os.environ.get("SICUNET_MODE", "patched")
        u = urlsplit(self.path)
        c = parse_qs(u.query, keep_blank_values=True).get("c", [None])[0]
        if u.path != "/" or c is None:
            self._send(200, "<html><body>SICUNET login</body></html>")
        elif mode == "always":
            self._send(200, PASSWD)
        elif mode == "vuln" and c.rstrip("\0") == "../../../../../etc/passwd":
            self._send(200, PASSWD)
        else:
            self._send(200, "<html><body>page not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
