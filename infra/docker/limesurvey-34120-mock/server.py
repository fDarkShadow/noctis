#!/usr/bin/env python3
# Mock for LimeSurvey's ComfortUpdate backup action (CVE-2025-34120), replies as seen on real 2.06+ installs.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LS_MODE", "patched")
PREFIX = os.environ.get("LS_PREFIX", "")
PATH_FORMAT = os.environ.get("LS_URL_FORMAT", "get") == "path"
ROUTE = "/index.php/admin/update/sa/backup" if PATH_FORMAT else "/index.php?r=admin/update/sa/backup"
LOGIN = "/index.php/admin/authentication/sa/login" if PATH_FORMAT else "/index.php?r=admin/authentication/sa/login"
ERROR = (
    '\n<h2 class="maintitle" style="color: red;">Could not retrieve update info data</h2>\n'
    '<div style="padding: 10px">ComfortUpdate could not find the update info data.</div>\n'
    '<a class="button ui-button limebutton" href="%s" role="button">Cancel</a>\n'
)
HOME = '<!DOCTYPE html><html><head><meta name="generator" content="LimeSurvey" /></head><body>No available surveys</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            # Unrelated application that answers 200 with a full page everywhere.
            self._send(200, '<html><body><h2 class="maintitle">admin/globalsettings limebutton</h2></body></html>')
        elif self.path != PREFIX + ROUTE:
            self._send(200, HOME)
        elif MODE == "vuln":
            settings = PREFIX + ROUTE.replace("admin/update/sa/backup", "admin/globalsettings")
            self._send(200, ERROR % settings)
        else:
            self._send(302, "", {"Location": PREFIX + LOGIN})

    def do_GET(self):
        self._send(200, HOME)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
