#!/usr/bin/env python3
"""Joomla SmartFormer manifest mock.

SMF_MODE:
  vuln     the manifest declares version 2.4.1
  patched  the manifest declares version 2.4.2
  other    200 XML for another component declaring 2.4.1 (must not match)
SMF_DIR: Joomla directory (default: web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SMF_MODE", "patched")
BASE = os.environ.get("SMF_DIR", "").rstrip("/")
PATH = BASE + "/administrator/components/com_smartformer/smartformer_joomla1.5.xml"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != PATH:
            self._send(404, "Not found")
            return
        name = "Other Component" if MODE == "other" else "Smart Former"
        ver = "2.4.2" if MODE == "patched" else "2.4.1"
        self._send(200, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<install type=\"component\" version=\"1.5\">\n"
                   "<name>%s</name>\n<version>%s</version>\n</install>\n" % (name, ver), "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
