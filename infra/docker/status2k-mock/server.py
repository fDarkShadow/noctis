#!/usr/bin/env python3
"""Status2K mock — CVE-2014-5091 (multies eval() backdoor) + CVE-2014-5088 (login.php XSS).

The app is installed under STATUS2K_DIR (default /s2k, the directory used in the
advisory). Vuln: includes/functions.php evaluates the `multies` expression
`echo '<str>'.(<a>+<b>);` the way PHP's eval() would, and admin/login.php
reflects the posted username unescaped. Patched: functions.php has no eval (it
only reflects the raw parameter text back, which must not be mistaken for code
execution) and login.php HTML-encodes the username.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("STATUS2K_MODE", "patched") == "vuln"
# STATUS2K_EVAL=off: vuln build without the backdoor (only the XSS), so the
# XSS branch of the feed is exercised on its own.
EVAL_ON = VULN_MODE and os.environ.get("STATUS2K_EVAL", "on") != "off"
BASE = os.environ.get("STATUS2K_DIR", "/s2k").rstrip("/")

LOGIN_PAGE = """<html><head><title>Status2k - Login</title></head>
<body><h1>Status2k</h1>{msg}
<form method="post" action="login.php">
Username: <input type="text" name="username"><br>
Password: <input type="password" name="password"><br>
<input type="submit" name="Submit" value="Login >>">
</form><div class="footer">Powered by <a href="http://www.status2k.com">Status2k</a></div>
</body></html>"""

ECHO_EXPR = re.compile(r"^\s*echo\s*'([A-Za-z0-9]*)'\s*\.\s*\(\s*(\d+)\s*\+\s*(\d+)\s*\)\s*;\s*$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == BASE + "/admin/login.php":
            self._send(200, LOGIN_PAGE.format(msg=""))
        elif u.path == BASE + "/includes/functions.php":
            code = parse_qs(u.query).get("multies", [""])[0]
            if EVAL_ON:
                m = ECHO_EXPR.match(code)
                out = (m.group(1) + str(int(m.group(2)) + int(m.group(3)))) if m else ""
                self._send(200, out)
            else:
                # Fixed build: no eval(); echoing the raw text back must not match.
                self._send(200, "<!-- multies: %s -->" % code)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        if u.path == BASE + "/admin/login.php":
            n = int(self.headers.get("Content-Length") or 0)
            form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
            user = form.get("username", [""])[0]
            shown = user if VULN_MODE else html.escape(user)
            self._send(200, LOGIN_PAGE.format(msg="<p class=\"error\">Invalid login for user %s</p>" % shown))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
