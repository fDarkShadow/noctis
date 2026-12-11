#!/usr/bin/env python3
"""Xerver HTTP Server mock — CVE-2009-3561 (chooseDirectory arbitrary directory listing).

XERVER_MODE:
  vuln     /action=chooseDirectory&currentPath=<p> lists sub-directories of a Unix root
           (Windows root for C:/); an unknown path lists nothing.
  patched  the action is refused (403).
  echo     every request answers with a page that names the root directories (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XERVER_MODE", "patched")
UNIX = ["bin", "boot", "dev", "etc", "home", "root", "tmp", "usr", "var"]
WIN = ["Documents and Settings", "Program Files", "Windows"]


def listing(dirs):
    return "<html><body>" + "".join('<a href="#">%s</a><br>' % d for d in dirs) + "</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, listing(UNIX + WIN))
        if not self.path.startswith("/action=chooseDirectory&currentPath="):
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(403, "Forbidden")
        p = self.path.split("currentPath=", 1)[1]
        if p == "/":
            return self._send(200, listing(UNIX))
        if p.upper() == "C:/":
            return self._send(200, listing(WIN))
        self._send(200, listing([]))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
