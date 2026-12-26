#!/usr/bin/env python3
"""oVirt Engine welcome page (CVE-2024-0822). PRODUCT=other serves another brand."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OVIRT0822_MODE", "patched")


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
        if self.path != "/ovirt-engine/":
            self._send(404, "Not Found")
            return
        version = "4.5.5-1.el8" if MODE == "vuln" else "4.5.6-1.el8"
        title = "oVirt Open Virtualization Manager"
        if os.environ.get("PRODUCT") == "other":
            title = "Virtualization Manager"
        self._send(200, "<html><head><title>%s</title></head><body>"
                        '<div class="pf-l-split__item obrand_welcomePageVersionText">\n                    Version %s\n'
                        "                </div></body></html>" % (title, version))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
