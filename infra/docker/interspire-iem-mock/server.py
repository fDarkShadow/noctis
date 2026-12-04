#!/usr/bin/env python3
"""Interspire Email Marketer admin mock (CVE-2017-14322).

The application is installed under /iem/. admin/index.php logs a visitor in
from the "remember me" cookie IEM_CookieLogin = base64(serialize(array(
user, time, rand, takemeto))) when `rand` matches user 1's stored login-check
string.

IEM_MODE:
  vuln    — `rand` is compared loosely (PHP ==): the boolean true matches any
            non-empty string, so a forged cookie with rand = b:1 logs in as
            user 1 (admin). A wrong string is rejected.
  patched — strict comparison (===) against the stored string: only the real
            value logs in; the boolean and random strings get the login page.
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("IEM_MODE", "patched") == "vuln"
# IEM_SHOWINFO=off: Settings > showinfo is disabled (403), the admin panel
# stays reachable — exercises the feed's panel-only branch.
SHOWINFO_OFF = os.environ.get("IEM_SHOWINFO", "on") == "off"
BASE = "/iem/admin/index.php"
LOGIN_CHECK = "3f9a1c7e5b2d48a6"   # user 1's stored random login-check string

LOGIN_PAGE = """<!DOCTYPE html><html><head><title>Control Panel</title></head>
<body><div class="loginbox"><form method="post" action="index.php?Page=&Action=Login">
Username: <input type="text" name="ss_username"> Password: <input type="password" name="ss_password">
<input type="hidden" name="ss_takemeto" value="index.php">
<input type="submit" name="SubmitButton" value="Login"></form>
<p>Interspire Email Marketer &mdash; please log in.</p></div></body></html>
"""

HEADER = """<!DOCTYPE html><html><head><title>Control Panel</title></head><body>
<div class="loggedinas">Logged in as <b>admin</b></div>
<a href="index.php?Page=Logout">Logout</a>
"""

PANEL = HEADER + """<ul class="dashboard">
<li><a href="http://mail.example.test/iem/admin/index.php?Page=Addons&Addon=dbcheck">Check database</a></li>
<li><a href="http://mail.example.test/iem/admin/index.php?Page=Addons&Addon=checkpermissions">Check permissions</a></li>
</ul></body></html>
"""

SHOWINFO = """<!DOCTYPE html><html><head><title>phpinfo()</title></head><body>
<table><tr><td class="e">System </td><td class="v">Linux iem 4.9.0 x86_64</td></tr>
<tr><td class="e">Build Date </td><td class="v">Aug 10 2017 12:00:00</td></tr></table>
<h1>Configuration</h1>
<table><tr><td class="e">SERVER_ADMIN</td><td class="v">webmaster@example.test</td></tr>
<tr><td class="e">SERVER_ADDR</td><td class="v">10.0.0.5</td></tr></table>
</body></html>
"""


def parse_cookie(header):
    """Return the unserialized IEM_CookieLogin as {user, time, rand} or None."""
    m = re.search(r"(?:^|;\s*)IEM_CookieLogin=([^;]+)", header or "")
    if not m:
        return None
    try:
        raw = base64.b64decode(m.group(1).replace("%3D", "=")).decode("latin-1")
    except Exception:
        return None
    out = {}
    for m in re.finditer(r's:\d+:"(\w+)";(s:\d+:"([^"]*)"|i:(\d+)|b:([01]))', raw):
        k = m.group(1)
        if m.group(3) is not None:
            out[k] = m.group(3)
        elif m.group(4) is not None:
            out[k] = int(m.group(4))
        else:
            out[k] = m.group(5) == "1"
    return out


def logged_in(header):
    c = parse_cookie(header)
    if not c or str(c.get("user")) != "1" or "rand" not in c:
        return False
    rand = c["rand"]
    if VULN_MODE:
        # PHP loose ==: bool vs string compares bool(string)
        if isinstance(rand, bool):
            return rand == bool(LOGIN_CHECK)
        return str(rand) == LOGIN_CHECK
    return isinstance(rand, str) and rand == LOGIN_CHECK


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != BASE:
            self._send(404, "<html><body>Not Found</body></html>")
            return
        qs = parse_qs(url.query)
        if not logged_in(self.headers.get("Cookie")):
            self._send(200, LOGIN_PAGE)
            return
        if qs.get("Page") == ["Settings"] and qs.get("Action") == ["showinfo"]:
            if SHOWINFO_OFF:
                self._send(403, "<html><body>Forbidden</body></html>")
            else:
                self._send(200, SHOWINFO)
        else:
            self._send(200, PANEL)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
