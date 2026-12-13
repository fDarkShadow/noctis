#!/usr/bin/env python3
"""HP OfficeJet Pro device-management contacts mock (no CVE).

GET /DevMgmt/Email/Contacts

HPOJC_MODE
  vuln     the XML contact list is served without authentication
  patched  the endpoint asks for the administrator login (401)
  echo     honeypot: every path returns the contact list XML
  partial  root element only, without the other markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HPOJC_MODE", "patched")
XML = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<emaildyn:EmailContacts xmlns:dd="http://www.hp.com/schemas/imaging/con/dictionaries/1.0/" '
    'xmlns:emaildyn="http://www.hp.com/schemas/imaging/con/ledm/emailservicedyn/2009/06/12">'
    "<emaildyn:Contact/></emaildyn:EmailContacts>"
)
PARTIAL = '<emaildyn:EmailContacts xmlns:dd="x"></emaildyn:EmailContacts>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, XML)
        if path != "/DevMgmt/Email/Contacts":
            return self._send(404, "Not found", "text/plain")
        if MODE == "vuln":
            return self._send(200, XML)
        if MODE == "partial":
            return self._send(200, PARTIAL)
        self._send(401, "Authentication required", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
