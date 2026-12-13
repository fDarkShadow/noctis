#!/usr/bin/env python3
# Mock for the innoEDIT innoedit.cgi download parameter command execution.
#
# INNO_MODE
#   vuln    : download=;echo X$((a*b))| prints X<a*b> (shell arithmetic emulated).
#   patched : the download value is treated as a file name and refused.
#   echo    : reflects the raw request line in the body (never evaluates the product).
# INNO_DIR : install folder, default "/innoedit"; other folders answer 404.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("INNO_MODE", "patched")
DIR = os.environ.get("INNO_DIR", "/innoedit")
ECHO = re.compile(r"^;echo (\S+?)\$\(\((\d+)\*(\d+)\)\)\|$")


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
        u = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>" + unquote(self.path) + "</body></html>")
        elif u.path == DIR + "/innoedit.cgi":
            val = parse_qs(u.query).get("download", [""])[0]
            m = ECHO.match(val)
            if MODE == "vuln" and m:
                self._send(200, m.group(1) + str(int(m.group(2)) * int(m.group(3))) + "\n")
            else:
                self._send(200, "<html><body>File not found</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
