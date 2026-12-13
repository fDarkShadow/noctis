#!/usr/bin/env python3
# Mock for the Toshiba e-STUDIO TopAccess interface (double-slash administrator page bypass).
#
# TOSH_MODE
#   vuln    : /TopAccess//Administrator/... is served without a login.
#   patched : administrator pages answer 401.
#   plain   : like vuln, but the Server header does not name TOSHIBA.
#   login   : the double-slash path answers 200 with a login page only.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TOSH_MODE", "patched")
PAGE = "<HTML><HEAD><TITLE>Save as file Setting</TITLE></HEAD><BODY><TABLE><TR><TD>Protocol</TD><TD>FTP</TD></TR><TR><TD>Server Name</TD><TD>ftp.example</TD></TR><TR><TD>Password</TD><TD>*****</TD></TR></TABLE></BODY></HTML>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "Apache" if MODE == "plain" else "TOSHIBA TEC Embedded HTTP"

    def do_GET(self):
        if self.path == "/TopAccess//Administrator/Setup/ScanToFile/List.htm":
            if MODE in ("vuln", "plain"):
                return self._send(200, PAGE)
            if MODE == "login":
                return self._send(200, "<HTML><HEAD><TITLE>TopAccess Login</TITLE></HEAD><BODY>Login</BODY></HTML>")
            return self._send(401, "<HTML><BODY>Authentication required</BODY></HTML>")
        self._send(404, "<HTML><BODY>Not found</BODY></HTML>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
