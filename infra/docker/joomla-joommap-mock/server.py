#!/usr/bin/env python3
"""JoomMap component manifest (CVE-2026-136379): vuln 6.0.1, patched 6.1.0,
JOOMMAP_MODE=other is another component answering on the same path."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JOOMMAP_MODE", "patched")
NAME = "Other component" if MODE == "other" else "com_joommap"
VERSION = "6.1.0" if MODE == "patched" else "6.0.1"
MANIFEST = ("""<?xml version="1.0" encoding="utf-8"?>
<extension type="component" method="upgrade">
  <name>%s</name>
  <author>JoomBoost</author>
  <version>%s</version>
</extension>
""" % (NAME, VERSION)).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = self.path == "/administrator/components/com_joommap/joommap.xml"
        body = MANIFEST if ok else b"Not found"
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/xml" if ok else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
