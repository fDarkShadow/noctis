#!/usr/bin/env python3
"""SolarWinds Web Help Desk settings page reachability (CVE-2025-40551, CVE-2025-40553). Modes (WHD_MODE): vuln, patched, other (not WHD, marker everywhere)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WHD_MODE", "patched")

SESSION = "Zk3pQ9sT1uV5wX7yA2bC4d"
SETTINGS = '<div id="externalAuthContainer"><label>SAML 2.0</label></div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<title>Portal</title>" + (SETTINGS if "bogus.wo" in self.path else ""))
        elif self.path == "/helpdesk/WebObjects/Helpdesk.woa":
            self._send(200, "<title>Web Help Desk</title><form>login</form>",
                       headers=[("x-webobjects-session-id", SESSION)])
        elif (MODE == "vuln" and self.path ==
              "/helpdesk/WebObjects/Helpdesk.woa/wo/bogus.wo/%s/1.0?badparam=/ajax/&wopage=LoginPref" % SESSION):
            self._send(200, SETTINGS)
        elif self.path.startswith("/helpdesk/"):
            self._send(200, "<title>Web Help Desk</title><form>login</form>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
