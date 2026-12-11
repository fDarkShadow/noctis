#!/usr/bin/env python3
"""NetWare Enterprise Web Server viewcode.jse mock — CVE-2001-1580.

VIEWCODE_MODE:
  vuln      viewcode.jse reads any file named after the ../ sequence (200, content)
  patched   sample page removed: 404 (default)
  catchall  every URL answers 200 with a page quoting the request path in lower case
  upper     every URL answers 200 with a page quoting the request path upper-cased
  error     viewcode answers 500 quoting AUTOEXEC.NCF for that file, 404 for others
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VIEWCODE_MODE", "patched")
PREFIX = "/lcgi/sewse.nlm?sys:/novonyx/suitespot/docs/sewse/viewcode.jse+httplist+httplist/"
AUTOEXEC = """<HTML><BODY><H3>Source of SYS:\\SYSTEM\\AUTOEXEC.NCF</H3><PRE>
SET Time Zone = UTC
FILE SERVER NAME NOCTIS-NW
SERVERID 5A5A5A5A
LOAD ADDRESS SPACE = NOCTIS
</PRE></BODY></HTML>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "Netscape-Enterprise/3.5.1G"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        if MODE == "catchall":
            self._send(200, "<HTML><BODY>Not found: %s</BODY></HTML>" % path)
        elif MODE == "upper":
            self._send(200, "<HTML><BODY>NOT FOUND: %s</BODY></HTML>" % path.upper())
        elif MODE == "error" and path.startswith(PREFIX):
            name = path.rsplit("/", 1)[-1]
            if name.lower() == "autoexec.ncf":
                self._send(500, "<HTML><BODY>ERROR reading AUTOEXEC.NCF</BODY></HTML>")
            else:
                self._send(404, "<HTML><BODY>not found</BODY></HTML>")
        elif MODE == "vuln" and path.startswith(PREFIX):
            if path.rsplit("/", 1)[-1].lower() == "autoexec.ncf" and "../../../../../system/" in path:
                self._send(200, AUTOEXEC)
            else:
                self._send(404, "<HTML><BODY><H1>File not found</H1></BODY></HTML>")
        elif path == "/":
            self._send(200, "<HTML><HEAD><TITLE>NetWare Enterprise Web Server</TITLE></HEAD><BODY>Welcome</BODY></HTML>")
        else:
            self._send(404, "<HTML><BODY><H1>404 Not Found</H1></BODY></HTML>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
