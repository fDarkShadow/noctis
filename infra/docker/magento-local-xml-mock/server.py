#!/usr/bin/env python3
"""Magento app/etc/local.xml disclosure mock.

MAGENTO_LOCALXML_MODE:
  vuln     /app/etc/local.xml (also under /magento) is served as XML, other paths 404
  patched  app/ is denied (403) as Magento's .htaccess does
  echo     honeypot: every request returns a local.xml-like page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MAGENTO_LOCALXML_MODE", "patched")
XML = (
    "<?xml version=\"1.0\"?>\n<config><global><resources><default_setup><connection>"
    "<host>localhost</host><username>magento</username><password>s3cr3t</password>"
    "<dbname>magento</dbname></connection></default_setup></resources></global></config>\n"
)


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
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            return self._send(200, XML, "text/xml")
        if path in ("/app/etc/local.xml", "/magento/app/etc/local.xml"):
            if MODE == "vuln":
                return self._send(200, XML, "text/xml")
            return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
