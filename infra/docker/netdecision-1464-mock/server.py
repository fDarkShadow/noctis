#!/usr/bin/env python3
# Mock for CVE-2012-1464 — NetDecision Dashboard Server script path disclosure.
#
# ND_MODE
#   vuln    : Server header NetDecision-HTTP-Server; "/?" returns a script-path error.
#   patched : same product, "/?" returns the normal page.
#   generic : another product whose every reply is the same error text (no fingerprint).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ND_MODE", "patched")
ERR = "Failed to open script file: C:\\Program Files\\NetMechanica\\NetDecision\\Script Folders\\DashboardServer\\index.htm"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "NetDecision-HTTP-Server" if MODE != "generic" else "other"

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1] if " " in self.requestline else "/"
        if MODE == "generic":
            self._send(200, ERR)
        elif raw == "/?" and MODE == "vuln":
            self._send(200, ERR)
        elif raw in ("/", "/?"):
            self._send(200, "<html><body>NetDecision Dashboard</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
