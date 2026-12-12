#!/usr/bin/env python3
"""Western Digital My Net router mock (CVE-2013-5006: main_internet.php discloses the admin password).

WDMN5006_MODE:
  vuln     /main_internet.php answers without login and embeds var pass="..." (Server: MyNetN750)
  patched  /main_internet.php redirects to the login page
  other    another WESTERN DIGITAL router page with the var pass assignment but no MyNetN banner
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WDMN5006_MODE", "patched")
PAGE = ("<html><head><title>WESTERN DIGITAL</title></head><body><h1>WIRELESS ROUTER</h1>"
        "<script>var pass=\"noctis-mock-pw\";</script></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server, extra=()):
        body = body.encode()
        self.send_response(code, None)
        self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "MyNetN750" if MODE != "other" else "lighttpd/1.4"

    def send_response(self, code, message=None):
        # keep the default Server header out: _send sets its own
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    def do_GET(self):
        server = "MyNetN750" if MODE != "other" else "lighttpd/1.4"
        if self.path != "/main_internet.php":
            self._send(404, "Not found", server)
        elif MODE == "patched":
            self._send(302, "", server, [("Location", "/login.php")])
        else:
            self._send(200, PAGE, server)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
