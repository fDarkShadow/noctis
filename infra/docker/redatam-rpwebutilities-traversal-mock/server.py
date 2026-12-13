#!/usr/bin/env python3
"""Redatam WebServer rpwebutilities.exe LFN traversal mock.

REDATAM_MODE:
  vuln     the text function names the install folder for an absent file and returns prt/webservermain.inl through "../"
  patched  the LFN parameter is validated: every request gets a generic error
  echo     honeypot: every request returns a page holding PORTALTITLE=
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("REDATAM_MODE", "patched")
FOLDER = "C:\\Program Files\\Redatam\\WebServer\\"
INL = "PORTALTITLE=Redatam Portal\nPORTALLANG=en\n"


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
        raw = self.path
        if MODE == "echo":
            return self._send(200, INL)
        if not raw.startswith("/redbin/rpwebutilities.exe/text?") or MODE != "vuln":
            return self._send(404, "Not found")
        if "LFN=" not in raw:
            return self._send(404, "Not found")
        lfn = unquote(raw.split("LFN=", 1)[1].split("&", 1)[0]).split("\x00", 1)[0]
        if "../" in lfn and lfn.endswith("prt/webservermain.inl"):
            return self._send(200, INL)
        self._send(200, "File not found in folder [%s]" % FOLDER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
