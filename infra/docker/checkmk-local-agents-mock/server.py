#!/usr/bin/env python3
"""Checkmk custom agent folder. CMK_MODE: vuln (folder listed), patched (alias removed, 404), other (no Checkmk), catchall (every path returns a listing), nologin (listing but no Checkmk login page). CMK_SITE: site name."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CMK_MODE", "patched")
SITE = os.environ.get("CMK_SITE", "cmk")
LOGIN = ('<html><head><title>Checkmk Local site ' + SITE + '</title></head><body><form id="form_login" action="login.py">'
         '<input type="text" name="_username"><input type="password" name="_password"></form>'
         '<div id="foot">&copy; <a href="https://checkmk.com">Checkmk GmbH</a></div></body></html>')


def listing(path):
    title = "Index of " + path.rstrip("/")
    return "<html><head><title>%s</title></head><body><h1>%s</h1><ul></ul></body></html>" % (title, title)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            self._send(404, "Not found")
        elif path == "/":
            self._send(302, "", [("Location", "http://%s/%s/" % (self.headers.get("Host", "localhost"), SITE))])
        elif path == "/%s/check_mk/login.py" % SITE and MODE != "nologin":
            self._send(200, LOGIN)
        elif MODE == "catchall":
            self._send(200, listing(path))
        elif MODE in ("vuln", "nologin") and path == "/%s/check_mk/local/agents/" % SITE:
            self._send(200, listing(path))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
