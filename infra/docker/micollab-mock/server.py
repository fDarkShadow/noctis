#!/usr/bin/env python3
import os, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("MICOLLAB_MODE", "patched") == "vuln"

AXIS2_SERVICES = (
    "<html><body>"
    "Available services<br/>"
    "Service Description<br/>"
    "NuPointWSService"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        happy = "/axis2-AWC/axis2-web/HappyAxis.jsp"
        happy_page = "<html><head><title>Axis2 Happiness Page</title></head><body>Axis2 Happiness Page</body></html>"
        if self.path == happy:
            if os.environ.get("MICOLLAB_HAPPY_OPEN"):
                self._send(200, happy_page)
            else:
                self._send(403, "Forbidden", "text/plain")
        elif self.path in ("/npm-pwg/loginForm.jsp/..;/..;" + happy, "/npm-admin/login.do/..;/..;" + happy):
            if VULN_MODE:
                self._send(200, happy_page)
            else:
                self._send(403, "Forbidden", "text/plain")
        elif self.path == "/npm-pwg/..;/axis2-AWC/services/listServices":
            if VULN_MODE:
                self._send(200, AXIS2_SERVICES)
            else:
                self._send(403, "Forbidden", "text/plain")
        elif self.path == "/npm-pwg/services/listServices":
            self._send(403, "Forbidden", "text/plain")
        else:
            self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
