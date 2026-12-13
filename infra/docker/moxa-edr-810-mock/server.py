#!/usr/bin/env python3
"""Moxa EDR-810 secure router web interface mock — config / log files
(CVE-2016-8346).

MOXA_EDR810_MODE:
  vuln             — old firmware: the files are served without login
  patched          — fixed firmware: files need a login (redirect)
  patched_catchall — answers 200 with the same page for every path; the page
                     carries the signatures, the control request must catch it
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOXA_EDR810_MODE", "patched")

LOGIN = "<html><body><form action=\"/init.asp\">Username Password</form></body></html>"

CFG = (
    "! ---------- EDR-810 Configuration ----------\n"
    "hostname EDR-810\nusername admin password secret\n"
)
LOG = "Index\tBootup\tDate\tTime\tEvent\n1\t1\t2016/10/01\t10:00:00\tPower on\n"
EVT = "Index   Date   Time   Event\n1   2016/10/01   10:00:01   Link up\n"

FILES = {
    "/MOXA_CFG.ini": CFG,
    "/MOXA_LOG.ini": LOG,
    "/MOXA_IPSec_LOG.ini": EVT,
    "/MOXA__Firewall_LOG.ini": EVT,
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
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
            self._send(200, CFG + LOG + EVT, "text/html")
        elif path in FILES:
            if MODE == "vuln":
                self._send(200, FILES[path])
            else:
                self._send(302, "", extra={"Location": "/Login.asp"})
        elif path in ("/", "/Login.asp", "/index.asp"):
            self._send(200, LOGIN, "text/html")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
