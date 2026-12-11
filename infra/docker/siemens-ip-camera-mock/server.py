#!/usr/bin/env python3
"""Siemens/Vanderbilt IP camera readfile.cgi credentials disclosure mock (CVE-2016-9155).

vuln:    GET /cgi-bin/readfile.cgi?query=ADMINID returns the Adm_ID / Adm_Pass1 /
         Adm_Pass2 / Language JavaScript variables.
patched: the CGI answers 401 (authentication required).
reflect: decoy that echoes the request line back (the variables are never in it).
Env: CAM_MODE vuln|patched|reflect.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CAM_MODE", "patched")
LEAK = ('var Adm_ID="admin";\nvar Adm_Pass1="NoctisSecret1";\n'
        'var Adm_Pass2="NoctisSecret1";\nvar Language="en";\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Server", "Boa by topco")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "reflect":
            self._send(200, "<html><body>You requested " + self.path + "</body></html>")
        elif self.path == "/cgi-bin/readfile.cgi?query=ADMINID":
            if MODE == "vuln":
                self._send(200, LEAK)
            else:
                self._send(401, "<html><body>Unauthorized</body></html>")
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
