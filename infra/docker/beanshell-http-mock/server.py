#!/usr/bin/env python3
# Mock for the BeanShell remote server mode HTTP console.
#
# BSH_MODE
#   vuln    : GET / returns the "BeanShell Remote Session" console page, other paths 404.
#   patched : no console, GET / returns an unrelated page.
#   blanket : the console page for every path — the absent-path witness keeps it from being reported.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BSH_MODE", "patched")
CONSOLE = "<html><head><title>BeanShell Remote Session</title></head><body><h2>BeanShell Remote Session</h2><form><textarea name=\"script\"></textarea></form></body></html>"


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
        if MODE == "blanket" or (MODE == "vuln" and self.path.split("?")[0] == "/"):
            self._send(200, CONSOLE)
        elif MODE == "vuln":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, "<html><body>It works</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
