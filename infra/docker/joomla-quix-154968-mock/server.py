#!/usr/bin/env python3
# Quix Page Builder manifest. vuln: 6.5.1; patched: 6.5.2.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("QUIX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other" or self.path != "/administrator/components/com_quix/quix.xml":
            self._send(404, "Not found")
            return
        version = "6.5.1" if MODE == "vuln" else "6.5.2"
        self._send(200, (
            '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" version="3.0" method="upgrade">\n'
            '<name>com_quix</name>\n<version>%s</version>\n<tag>free</tag>\n</extension>\n') % version, "application/xml")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
