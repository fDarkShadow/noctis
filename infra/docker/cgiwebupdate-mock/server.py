#!/usr/bin/env python3
"""cgiWebupdate.exe CGI mock (CVE-2001-1150).

CGIWEBUPDATE_MODE:
  vuln       /cgi-bin/cgiWebupdate.exe answers 200 (CGI output), other .exe 404
  patched    CGI absent: 404
  reflector  honeypot: every path answers 200, so the absent-.exe control must suppress the finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CGIWEBUPDATE_MODE", "patched")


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
        uri = self.path.split("?", 1)[0]
        if MODE == "reflector" or (MODE == "vuln" and uri == "/cgi-bin/cgiWebupdate.exe"):
            self._send(200, "<html><body>Web Update</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
