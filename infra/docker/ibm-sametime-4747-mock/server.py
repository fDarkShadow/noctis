#!/usr/bin/env python3
"""IBM Sametime Meeting Server WebAttendFrameset reflection mock (CVE-2014-4747/4748).

SAMETIME_MODE:
  vuln     WebAttendFrameset writes the raw (percent-encoded) subject into the page
  patched  the agent answers without the subject
  echo     honeypot without the Sametime welcome page: every path echoes the request line
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SAMETIME_MODE", "patched")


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
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % self.path)
        elif parts.path == "/stcenter.nsf":
            self._send(200, "<html><title>IBM Lotus Sametime</title><body>Welcome to IBM Lotus Sametime</body></html>")
        elif parts.path == "/stconf.nsf/WebAttendFrameset":
            raw = parts.query.split("subject=", 1)[1] if "subject=" in parts.query else ""
            if MODE != "vuln":
                raw = ""
            self._send(200, "<html><head><title>IBM Lotus Sametime - %s</title></head></html>" % raw)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
