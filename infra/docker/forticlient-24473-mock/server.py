#!/usr/bin/env python3
"""FortiClient for Windows port 8053 mock (CVE-2025-24473).

FC_MODE: vuln (directory index of the install folder), patched (404), other (unrelated index),
catchall (the same listing for every path).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FC_MODE", "patched")


def index(names):
    links = "".join('<li><a href="%s">%s</a></li>\n' % (n, n) for n in names)
    return "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><ul>\n%s</ul></body></html>" % links


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        listing = index(["FortiClient.exe", "FortiTray.exe", "FortiSettings.exe", "av_engine.dll"])
        if MODE == "catchall" or (MODE == "vuln" and self.path == "/"):
            self._send(200, listing)
        elif MODE == "other" and self.path == "/":
            self._send(200, index(["FortiClient.exe", "setup.log", "notes.txt"]))
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
