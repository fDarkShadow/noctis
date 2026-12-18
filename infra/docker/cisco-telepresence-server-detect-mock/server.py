#!/usr/bin/env python3
"""Cisco TelePresence Server detection mock (no CVE).

GET /system.xml

CISCO_TPS_MODE
  vuln     /system.xml carries the Telepresence Server model document
  patched  the document is not served (404)
  echo     every path returns the document (control must suppress it)
  partial  200 XML without the model marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CISCO_TPS_MODE", "patched")
DOC = ("<?xml version=\"1.0\"?><system><model>Telepresence Server on Virtual Machine</model>"
       "<softwareVersion>4.4(1.68)</softwareVersion><buildVersion>4.4(1.68)</buildVersion></system>")
PLAIN = "<?xml version=\"1.0\"?><system><model>Other Device</model></system>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, DOC)
        if path == "/system.xml":
            if MODE == "vuln":
                return self._send(200, DOC)
            if MODE == "partial":
                return self._send(200, PLAIN)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
