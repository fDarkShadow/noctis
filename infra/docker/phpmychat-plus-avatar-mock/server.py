#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# PMC_MODE: vuln (pmc_password printed raw), patched (HTML-encoded), noprod (reflects raw but is not phpMyChat-Plus)
MODE = os.environ.get("PMC_MODE", "patched")
DIR = os.environ.get("PMC_DIR", "/plus").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == DIR + "/index.php":
            if MODE == "noprod":
                return self._send(200, "<html><head><TITLE>Welcome</TITLE></head></html>")
            return self._send(200, "<html><head><TITLE>My WonderfulWideWeb Chat - phpMyChat-Plus</TITLE></head></html>")
        if u.path == DIR + "/avatar.php":
            v = parse_qs(u.query).get("pmc_password", [""])[0]
            if MODE == "patched":
                v = html.escape(v, quote=True)
            return self._send(200, '<html><body><input name="pmc_password" value="' + v + '"></body></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
