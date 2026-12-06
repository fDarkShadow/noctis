#!/usr/bin/env python3
"""Episodex Guestbook mock — CVE-2005-1685 (admin.asp authentication bypass).

The real product (ASP, "powered by Sven Moderow's GuestBook") is gone; the
pages below only carry the markers the public checks and advisory describe.

GUESTBOOK_MODE:
  vuln      admin.asp serves the settings form ("Save Configuration") without login.
  vuln_entity  same, footer apostrophe written as &#39;.
  patched   admin.asp asks for the administrator password (login form, same footer).
  redirect  admin.asp redirects to a login page (302).
  catchall  every path answers 200 with the settings page (front-end catch-all) — TN.
GUESTBOOK_DIR: install prefix (default /guestbook; "/" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GUESTBOOK_MODE", "patched")
DIR = os.environ.get("GUESTBOOK_DIR", "/guestbook").rstrip("/")

FOOTER = "<p class=\"small\">powered by Sven Moderow's GuestBook</p>"

SETTINGS = """<html>
<head><title>GuestBook - Administration</title></head>
<body>
<h2>GuestBook Configuration</h2>
<form method="post" action="admin.asp?action=save">
<table border="0">
<tr><td>Title:</td><td><input type="text" name="title" value="My GuestBook"></td></tr>
<tr><td>Entries per page:</td><td><input type="text" name="perpage" value="10"></td></tr>
<tr><td>Admin e-mail:</td><td><input type="text" name="email" value="webmaster@example.com"></td></tr>
<tr><td>Admin password:</td><td><input type="password" name="adminpw" value=""></td></tr>
<tr><td colspan="2"><input type="submit" value="Save Configuration"></td></tr>
</table>
</form>
<a href="default.asp">Back to the GuestBook</a>
%FOOTER%
</body>
</html>
"""

LOGIN = """<html>
<head><title>GuestBook - Administration</title></head>
<body>
<h2>Administration Login</h2>
<form method="post" action="admin.asp?action=login">
Password: <input type="password" name="password"> <input type="submit" value="Login">
</form>
%FOOTER%
</body>
</html>
"""

INDEX = """<html><head><title>GuestBook</title></head><body>
<h2>GuestBook</h2><a href="sign.asp">Sign the GuestBook</a>
%FOOTER%
</body></html>
"""


def page(tpl, entity=False):
    foot = FOOTER.replace("'", "&#39;") if entity else FOOTER
    return tpl.replace("%FOOTER%", foot)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Microsoft-IIS/6.0")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        admin = DIR + "/admin.asp"
        if MODE == "catchall":
            self._send(200, page(SETTINGS))
        elif path == admin and MODE == "vuln":
            self._send(200, page(SETTINGS))
        elif path == admin and MODE == "vuln_entity":
            self._send(200, page(SETTINGS, entity=True))
        elif path == admin and MODE == "redirect":
            self._send(302, "", extra={"Location": DIR + "/login.asp"})
        elif path in (admin, DIR + "/login.asp"):
            self._send(200, page(LOGIN))
        elif path in ("/", DIR + "/", DIR + "/default.asp"):
            self._send(200, page(INDEX))
        else:
            self._send(404, "<html><body>The page cannot be found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
