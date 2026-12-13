#!/usr/bin/env python3
"""Tomcat JK status page mock — /status exposed.

JKST_MODE: vuln (/status shows the JK status page), patched (/status is 404), catchall (every path shows the page)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JKST_MODE", "patched")
PAGE = "<html><body><h1>Status information for worker1</h1><a href='jkstatus?scoreboard.reset'>reset</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall" or (MODE == "vuln" and self.path == "/status"):
            return self._send(200, PAGE)
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
