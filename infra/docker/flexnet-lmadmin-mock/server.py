#!/usr/bin/env python3
"""lmadmin web interface mock: the bundled online help names the release train."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FLEXNET_LMADMIN_MODE", "patched")
RELEASE = {"vuln": "2024 R1", "patched": "2026 R2"}


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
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
        if self.path == "/html/uihelp/Content/helplibrary/legal_info.htm" and MODE in RELEASE:
            self._send(200, "<html><body><h1>Legal Information</h1><p><span class=\"mc-variable\">FlexNet Publisher %s "
                            " lmadmin Online Help</span></p></body></html>" % RELEASE[MODE])
        elif self.path == "/html/uihelp/Content/helplibrary/legal_info.htm" and MODE == "other":
            self._send(200, "<html><body><p>FlexNet Publisher 2024 R1 License Administration Guide</p></body></html>")
        else:
            self._send(404, "<html><title>404 Not Found</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
