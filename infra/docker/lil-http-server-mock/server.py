#!/usr/bin/env python3
"""Lil' HTTP Server (LilHTTP) mock — CGI form demo /pbcgi.cgi for CVE-2002-1009.

Environment:
  LILHTTP_MODE  vuln: reflects the posted name/email unescaped
                patched: HTML-escapes them
  LILHTTP_SERVER  Server header (default "LilHTTP/2.2"; set to e.g. "nginx" to
                  mimic a foreign server that must not be reported)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("LILHTTP_MODE", "patched") == "vuln"
SERVER = os.environ.get("LILHTTP_SERVER", "LilHTTP/2.2")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/":
            self._send(200, "<html><body>Lil' HTTP Server</body></html>")
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if self.path.split("?", 1)[0] != "/pbcgi.cgi":
            return self._send(404, "<html><body>Not found</body></html>")
        name = data.get("name", [""])[0]
        email = data.get("email", [""])[0]
        if not VULN:
            name, email = html.escape(name), html.escape(email)
        self._send(200, "<html><body><h1>CGI Form Demo</h1>\nname=%s\nemail=%s\n</body></html>\n" % (name, email))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
