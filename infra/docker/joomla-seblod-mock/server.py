#!/usr/bin/env python3
"""SEBLOD manifests (CVE-2026-66914). MOCK_VARIANT: other = another component."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("SEBLOD_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = os.environ.get("SEBLOD_VERSION", "3.29.0" if VULN else "3.30.0")
        if self.path == "/administrator/components/com_cck/manifest.xml":
            name = "com_content" if VARIANT == "other" else "com_cck"
            self._send(200, '<?xml version="1.0"?>\n<extension type="component" method="upgrade">\n<name>%s</name>\n'
                       '<author>Octopoos</author>\n<version>%s</version>\n</extension>\n' % (name, version), "application/xml")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
