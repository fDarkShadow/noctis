#!/usr/bin/env python3
"""Mock of the Apache ActiveMQ < 5.11.2 fileserver web application on Windows (CVE-2015-1830).

ACTIVEMQ_MODE
  vuln    : backslash "..\\" sequences under /fileserver/ leave the application directory;
            present files (c:\\windows\\win.ini) are returned, absent ones give 404.
  patched : the traversal is rejected (404).
  blanket : a honeypot returning win.ini for every /fileserver/ path.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("ACTIVEMQ_MODE", "patched")
ROOT = "/apache-activemq/webapps/fileserver"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = unquote(self.path.split("?")[0]).replace("\\", "/").lower()
        if not p.startswith("/fileserver/"):
            self._send(404, "Not Found")
            return
        if MODE == "blanket":
            self._send(200, WIN_INI, "text/plain")
            return
        target = posixpath.normpath(ROOT + "/" + p[len("/fileserver/"):])
        if MODE == "vuln" and target in FILES:
            self._send(200, WIN_INI, "text/plain")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
