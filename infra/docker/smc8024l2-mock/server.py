#!/usr/bin/env python3
"""SMC Networks SMC8024L2 switch web interface mock (CVE-2012-2974).

SMC8024L2_MODE:
  vuln    — /status/status_ov.html is served to anyone (the bypass).
  patched — every page except the entry page asks for the login: a direct
            request for /status/status_ov.html gets the login page (200).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SMC8024L2_MODE", "patched") == "vuln"

INDEX = """<html><head><title>SMC Networks Web Interface</title></head>
<frameset rows="80,*"><frame src="top.html"><frame src="login.html"></frameset>
</html>
"""

LOGIN = """<html><head><title>SMC Networks Web Interface</title></head>
<body><form method="post" action="/login.cgi">
User Name: <input name="username"> Password: <input type="password" name="password">
<input type="submit" value="Login"></form>
<p>Please log in to view the Status Overview.</p></body></html>
"""

STATUS_OV = """<html><head><title>Status Overview</title>
<script>
var systemName = "SMC8024L2";
var macAddress = "00:13:F7:12:34:56";
var opVersion = "1.0.2.5";
</script></head>
<body><h2>Status Overview</h2></body></html>
"""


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
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, INDEX)
        elif path == "/login.html":
            self._send(200, LOGIN)
        elif path == "/status/status_ov.html":
            self._send(200, STATUS_OV if VULN_MODE else LOGIN)
        else:
            self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
