#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

LOGIN = '<html><head><title>NBG6716 - Login</title></head><body>Model:NBG6716</body></html>'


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
        mode = os.environ.get("NBG6716_MODE", "patched")
        u = urlsplit(self.path)
        if u.path == "/cgi-bin/luci":
            self._send(200, LOGIN)
        elif u.path == "/cgi-bin/ozkerz":
            b = parse_qs(u.query, keep_blank_values=True).get("beginIndex", [""])[0]
            if mode == "always" or (mode == "vuln" and b == "|id"):
                self._send(200, "uid=0(root) gid=0(root)\n")
            else:
                self._send(200, "<html><body>no events</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
