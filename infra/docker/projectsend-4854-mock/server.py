#!/usr/bin/env python3
"""ProjectSend actions.log.export.php mock (no CVE).

PROJECTSEND_EXPORT_MODE:
  vuln     the log export is served as a CSV attachment without login
  patched  login redirect (302 to index.php)
  nodisp   200 with the install entry but no Content-Disposition header
  echo     200 for any path, body is the request line (no install entry)
PROJECTSEND_EXPORT_DIR: directory the app lives in (default "" = web root, e.g. /projectsend)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PROJECTSEND_EXPORT_MODE", "patched")
APPDIR = os.environ.get("PROJECTSEND_EXPORT_DIR", "")

CSV = (
    '"Id","Timestamp","Action","Owner","Target","Affected user"\n'
    '"1","2016-03-02 10:11:12","ProjectSend was installed","admin","",""\n'
    '"2","2016-03-02 10:12:40","Logged in","admin","",""\n'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body=b"", ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo":
            self._send(200, "You requested " + self.requestline)
        elif path == APPDIR + "/includes/actions.log.export.php":
            if MODE == "vuln":
                self._send(200, CSV, "text/csv",
                           [("Content-Disposition", "attachment; filename=actions_log_2016-03-02_10-13-01.csv")])
            elif MODE == "nodisp":
                self._send(200, CSV, "text/csv")
            else:
                self._send(302, "", headers=[("Location", APPDIR + "/index.php")])
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
