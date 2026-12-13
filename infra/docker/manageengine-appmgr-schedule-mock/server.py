#!/usr/bin/env python3
"""ManageEngine Applications Manager maintenance-schedule disclosure mock.

MEAM_SCHED_MODE:
  vuln     /downTimeScheduler.do?method=maintenanceTaskListView... serves the schedule table
  patched  the page redirects to the login form
  echo     honeypot: every path serves the schedule table
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MEAM_SCHED_MODE", "patched")
TABLE = ("<html><body><table><tr><th>Schedule Name</th><th>Status</th><th>Occurrence</th></tr>"
         "<tr><td>Nightly</td><td>Active</td><td>Daily</td></tr></table><div>Zoho Corp</div></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, TABLE)
        if self.path.startswith("/downTimeScheduler.do?method=maintenanceTaskListView"):
            if MODE == "vuln":
                return self._send(200, TABLE)
            return self._send(302, "", {"Location": "/jsp/Login.jsp"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
