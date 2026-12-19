#!/usr/bin/env python3
"""HP Integrated Lights-Out (iLO) web interface detection mock (no CVE).

GET /            iLO login page
GET /xmldata?item=All   iLO management XML (firmware + generation)

HPILO_MODE
  vuln     the login page on /, XML on /xmldata, 404 elsewhere
  server   "Server: HPE-iLO-Server" on every reply, generic page on / (header-only detection)
  patched  generic 404 everywhere
  echo     the login page on every path (the absent-path control must suppress it)
  partial  200 generic page on / without any iLO marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HPILO_MODE", "patched")
PAGE = (
    "<html><head><title>HP iLO Login</title></head><body>"
    "Copyright 2002-2012 Hewlett-Packard Development Company, L.P.</body></html>"
)
XML = (
    "<?xml version=\"1.0\"?><RIMP><HSI><SBSN>CZ1234</SBSN></HSI>"
    "<MP><ST>1</ST><PN>Integrated Lights-Out 4 (iLO 4)</PN><FWRI>2.55</FWRI><SSO>0</SSO></MP></RIMP>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "HPE-iLO-Server" if MODE == "server" else "httpd"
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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln":
            if path == "/":
                return self._send(200, PAGE)
            if path == "/xmldata":
                return self._send(200, XML, "text/xml")
        if MODE in ("server", "partial") and path == "/":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
