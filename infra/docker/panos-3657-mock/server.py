#!/usr/bin/env python3
"""PAN-OS GlobalProtect portal mock for CVE-2016-3657 (PAN-SA-2016-0005).

GET  /global-protect/login.esp -> GlobalProtect portal login page (both modes).
POST /global-protect/login.esp -> HTTP 512 "Custom error" login-failure page.
  vuln    : any username, even over-long, reaches authentication ->
            var respMsg = "Authentication failed: Invalid username or password ";
  patched : username/password longer than the fixed limit are rejected ->
            var respMsg = "invalid user inputs";
            normal-length credentials still get "Authentication failed".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("PANOS_3657_MODE", "patched") == "vuln"
MAX_FIELD = 128

LOGIN_PAGE = """<!DOCTYPE html>
<html>
<head><title>GlobalProtect Portal</title></head>
<body class="pan_body">
<form name="login" method="post" action="/global-protect/login.esp">
<input type="hidden" name="prot" value="https:">
<input type="hidden" name="server" value="">
<input type="hidden" name="inputStr" value="">
<input type="hidden" name="action" value="getsoftware">
<input type="text" name="user" id="user">
<input type="password" name="passwd" id="passwd">
<input type="submit" name="ok" value="Log In">
</form>
</body>
</html>
"""

RESP_PAGE = """<!DOCTYPE html>
<html>
<head><title>GlobalProtect Portal</title>
<script type="text/javascript">
var respStatus = "Error";
var respMsg = "{msg}";
</script>
</head>
<body class="pan_body"><div id="error">{msg}</div></body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", reason=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/global-protect/login.esp":
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("latin-1") if length else ""
        if self.path.split("?")[0] != "/global-protect/login.esp":
            self._send(404, "Not found", "text/plain")
            return
        form = parse_qs(raw, keep_blank_values=True)
        user = form.get("user", [""])[0]
        passwd = form.get("passwd", [""])[0]
        if not VULN_MODE and (len(user) > MAX_FIELD or len(passwd) > MAX_FIELD):
            msg = "invalid user inputs"
        else:
            msg = "Authentication failed: Invalid username or password "
        self._send(512, RESP_PAGE.format(msg=msg), reason="Custom error")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
