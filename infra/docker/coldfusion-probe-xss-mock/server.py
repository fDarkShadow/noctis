#!/usr/bin/env python3
"""ColdFusion /CFIDE/probe.cfm User-Agent reflection mock.

CFPROBE_MODE
  vuln     probe.cfm writes the User-Agent unescaped; other paths 404
  patched  probe.cfm escapes the User-Agent
  echo     every path writes the User-Agent unescaped (the absent-page control must catch it)
"""
import os, html
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CFPROBE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        ua = self.headers.get("User-Agent", "")
        if MODE == "echo":
            return self._send(200, "<html><body>" + ua + "</body></html>")
        if self.path.split("?")[0] == "/CFIDE/probe.cfm":
            shown = ua if MODE == "vuln" else html.escape(ua)
            return self._send(200, "<html><body><h1>Probe</h1>Agent: " + shown + "</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
