#!/usr/bin/env python3
"""Mock ManageEngine DeviceExpert 5.9 — CVE-2014-5377.

Vuln mode: /ReadUsersFromMasterServlet answers without authentication with the
user list (<username>/<password> elements). Patched mode: the servlet is not
reachable without a session (404). Both serve the DeviceExpert landing page.

DEVICEEXPERT_BLANKET=1 turns the mock into an echo-style responder that answers
EVERY path with the landing title plus <username>/<password> elements (the
absent-path control must keep the feed quiet). DEVICEEXPERT_NO_TITLE=1 drops
the landing title (not DeviceExpert -> no finding).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DEVICEEXPERT_MODE", "patched") == "vuln"
BLANKET = os.environ.get("DEVICEEXPERT_BLANKET") == "1"
NO_TITLE = os.environ.get("DEVICEEXPERT_NO_TITLE") == "1"

LANDING = "<html><head><title>ManageEngine DeviceExpert</title></head><body>Login</body></html>"
USERS = (
    "<?xml version=\"1.0\"?><users>"
    "<user><username>admin</username><password>noctis-mock-pw</password></user>"
    "<user><username>guest</username><password>noctis-mock-pw2</password></user>"
    "</users>"
)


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
        path = self.path.split("?")[0]
        if BLANKET:
            self._send(200, LANDING + USERS)
        elif path == "/NCMContainer.cc" and not NO_TITLE:
            self._send(200, LANDING)
        elif VULN_MODE and path == "/ReadUsersFromMasterServlet":
            self._send(200, USERS, "text/xml")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
