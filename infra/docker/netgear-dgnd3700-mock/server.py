#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

PAGE = ('<html><body><p>You have successfully recovered the admin password.</p>'
        '<span>Router Admin Username</span>:&nbsp;admin<br>'
        '<span>Router Admin Password</span>:&nbsp;S3cr3tPass!<br></body></html>')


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
        mode = os.environ.get("DGND_MODE", "patched")
        u = urlsplit(self.path)
        nf = parse_qs(u.query).get("next_file", [""])[0]
        if u.path != "/setup.cgi":
            self._send(404, "Not found")
        elif mode == "always" or (mode == "vuln" and nf == "passwordrecovered.htm"):
            self._send(200, PAGE)
        else:
            self._send(401, "Unauthorized")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
