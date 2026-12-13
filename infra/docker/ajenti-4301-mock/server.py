#!/usr/bin/env python3
"""Ajenti respond_error reflected XSS mock (CVE-2014-4301).

AJENTI_MODE:
  vuln     /ajenti:static/<missing> answers 200 with the decoded path printed raw
  patched  the path is HTML-encoded
  echo     honeypot without the Ajenti login page: every path prints the decoded path raw
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("AJENTI_MODE", "patched")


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
        path = unquote(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % path)
        elif self.path == "/":
            self._send(200, "<html><head><title>Ajenti</title></head><body>"
                            "<h1>Ajenti</h1><form action=\"/login\">login</form></body></html>")
        elif self.path.startswith("/ajenti:static/"):
            if MODE != "vuln":
                path = html.escape(path)
            self._send(200, "<html><body><h1>Error</h1><pre>%s</pre></body></html>" % path)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
