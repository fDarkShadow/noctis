#!/usr/bin/env python3
"""Lexmark Scan to Network mock — CVE-2017-13771.

LEXSNF13771_MODE:
  vuln     ImportExportServlet?exportButton=clicked returns the settings export (cifs.uName / cifs.pwd).
  patched  the servlet requires authentication (401).
  other    not Lexmark: every path echoes the request URL raw (reflector, must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("LEXSNF13771_MODE", "patched")
EXPORT = ('cifs.server "files.example.invalid"\n'
          'cifs.uName "noctis"\n'
          'cifs.pwd "NOCTISDUMMY"\n')
PATH = "/cgi-bin/direct/printer/prtappauth/apps/ImportExportServlet"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, u.path + "?" + u.query, "text/html")
        if u.path == PATH:
            if MODE == "vuln" and "clicked" in parse_qs(u.query).get("exportButton", []):
                return self._send(200, EXPORT)
            return self._send(401, "Unauthorized")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
