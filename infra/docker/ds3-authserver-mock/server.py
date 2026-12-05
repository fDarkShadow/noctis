#!/usr/bin/env python3
# Mock for DS3 Authentication Server ServerAdmin flaws
# (CVE-2013-4096 / CVE-2013-4097 / CVE-2013-4098).
#
# Shapes from the 2013 advisory (Packet Storm 121862): every reply carries
# "Server: DS3-AuthServer"; ErrorViewer.jsp prints the "message" parameter in
# the error table; TestDRConnection.jsp answers the connectivity form with a
# READONLY TEST_RESULTS textarea holding
#   -REG-E-OPEN, error opening registry file </home/asadmin/softlink.reg>
#
# DS3_MODE
#   vuln     : both unauthenticated flaws present.
#   pathonly : ErrorViewer ignores "message" (fixed text), the DR test still
#              leaks the path — exercises the CVE-2013-4097 branch on its own.
#   patched  : ErrorViewer ignores "message", the DR test needs a login
#              (redirect to UserLogin.jsp) — no flaw reachable.
#   static   : ErrorViewer always prints the fixed text "Message" (the string
#              older checks send), the DR test needs a login.
#   other    : vuln pages, but no DS3-AuthServer Server header (another
#              product) — the feed's identification gate must stop it.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DS3_MODE", "patched")

LOGIN = """<html><head><title>DS3 Authentication Server</title></head>
<body><form name="LoginForm" method="post" action="UserLogin.jsp">
<table><tr><td>User Name</td><td><input type="text" name="USER_NAME"></td></tr>
<tr><td>Password</td><td><input type="password" name="PASSWORD"></td></tr>
</table><input type="submit" value="Login"></form></body></html>
"""

ERROR = """<html><head><title>Error Page</title></head>
<body><table>
<tr><th>Error Page</th></tr>
<tr><td><b>Error Message:</b></td></tr>
<tr><TD>{msg}</TD></tr>
</table></body></html>
"""

DR = """<html><head><title>Test DR Connection</title></head><body>
<form name="TestForm" method="post" action="TestDRConnection.jsp">
<textarea name="TEST_RESULTS" rows="20" cols="80" READONLY>
Attempting connection to {host}
-REG-E-OPEN, error opening registry file {lt}/home/asadmin/softlink.reg{gt}
-SYS-E-ERRMSG, No such file or directory
-SEC-E-NOAPPLN, permission rejected at security file /etc/softlink.login, line #9
</textarea></form></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Apache-Coyote/1.1" if MODE == "other" else "DS3-AuthServer"

    def _send(self, code, body, ct="text/html;charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _brackets(self):
        # The advisory shows the path between raw angle brackets; pathonly
        # serves the HTML-escaped form so the feed is tested with both.
        if MODE == "pathonly":
            return {"lt": "&lt;", "gt": "&gt;"}
        return {"lt": "<", "gt": ">"}

    def _route(self, form):
        parts = urlsplit(self.path)
        path = parts.path
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        if path == "/ServerAdmin/UserLogin.jsp":
            self._send(200, LOGIN)
        elif path == "/ServerAdmin/ErrorViewer.jsp":
            if MODE in ("vuln", "other"):
                msg = query.get("message", "")
            else:
                msg = "Message" if MODE == "static" else "An internal error occurred."
            self._send(200, ERROR.format(msg=msg))
        elif path == "/ServerAdmin/TestDRConnection.jsp":
            if MODE in ("vuln", "pathonly", "other") and self.command == "POST":
                host = html.escape(form.get("HOST_NAME", ""))
                self._send(200, DR.format(host=host, **self._brackets()))
            elif MODE in ("vuln", "pathonly", "other"):
                self._send(200, DR.format(host="", **self._brackets()))
            else:
                self._send(302, "", extra={"Location": "/ServerAdmin/UserLogin.jsp"})
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        self._route(dict(parse_qsl(raw, keep_blank_values=True)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
