#!/usr/bin/env python3
"""Moxa AWK wireless access point web interface mock — /asqc.asp
(CVE-2016-8722, firmware before 1.4).

MOXA_AWK_MODE:
  vuln             — old firmware: the system information page is served without login
  patched          — firmware 1.4: the page redirects to the login page
  patched_catchall — a server answering 200 with the same page for every path
                     (the page quotes "System Info" and "BIOS version")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOXA_AWK_MODE", "patched")

LOGIN = (
    "<html><head><title>Moxa AWK-3131A</title></head><body>"
    "<form method=\"post\" action=\"/login.asp\">"
    "Username <input name=\"Username\"> Password <input type=\"password\" name=\"Password\">"
    "<input type=\"submit\" value=\"Login\"></form></body></html>"
)

SYSINFO = (
    "<html><head><title>Moxa AWK-3131A</title></head><body>"
    "<h3>System Info</h3><table>"
    "<tr><td>Model name</td><td>AWK-3131A</td></tr>"
    "<tr><td>Firmware version</td><td>1.3</td></tr>"
    "<tr><td>BIOS version</td><td>1.0</td></tr>"
    "</table></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "patched_catchall":
            self._send(200, SYSINFO)
        elif path == "/asqc.asp":
            if MODE == "vuln":
                self._send(200, SYSINFO)
            else:
                self._send(302, "", extra={"Location": "/login.asp"})
        elif path in ("/", "/login.asp", "/index.asp"):
            self._send(200, LOGIN)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
