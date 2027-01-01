#!/usr/bin/env python3
"""Joomla RSMail! manifest mock (CVE-2025-50056).

GET [/joomla]/administrator/components/com_rsmail/rsmail.xml

RSMAIL_MODE     vuln | patched | other (another component's manifest) | absent
RSMAIL_VERSION  declared version (default 1.22.28 in vuln mode, 1.22.29 in patched mode)
RSMAIL_BASE     path prefix of the Joomla installation
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RSMAIL_MODE", "patched")
VERSION = os.environ.get("RSMAIL_VERSION") or ("1.22.29" if MODE == "patched" else "1.22.28")
BASE = os.environ.get("RSMAIL_BASE", "")
NAME = "com_rsfiles" if MODE == "other" else "COM_RSMAIL"
MANIFEST = ('<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" version="3.0" method="upgrade">\n'
            "<name>%s</name>\n<author>RSJoomla!</author>\n<version>%s</version>\n</extension>\n")


class Handler(BaseHTTPRequestHandler):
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
        if MODE != "absent" and path == BASE + "/administrator/components/com_rsmail/rsmail.xml":
            return self._send(200, MANIFEST % (NAME, VERSION), "application/xml")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
