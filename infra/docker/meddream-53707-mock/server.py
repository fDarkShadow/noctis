#!/usr/bin/env python3
"""MedDream PACS login page and modifyTranscript.php edit form (CVE-2025-53707).

MDT_MODE    vuln    : name is written unescaped into the form field
            patched : name is HTML-escaped
            echo    : no login page; every path reflects name unescaped (product gate control)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MDT_MODE", "patched")
LOGIN = (
    "<html><body><h2>Login</h2><form method=POST action='authenticate.php'>"
    "<input type=text name='formUsername'></form><SMALL>MedDream PACS Premium 7.3.6.870</SMALL></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        name = parse_qs(url.query).get("name", [""])[0]
        form = "<html><body><form method=post><input type=text name=name value='%s'></form></body></html>"
        if MODE == "echo":
            return self._send(200, form % name)
        if url.path == "/Pacs/login.php":
            return self._send(200, LOGIN)
        if url.path == "/Pacs/modifyTranscript.php":
            return self._send(200, form % (name if MODE == "vuln" else html.escape(name, quote=True)))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
