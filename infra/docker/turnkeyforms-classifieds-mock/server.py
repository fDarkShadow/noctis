#!/usr/bin/env python3
"""TurnkeyForms Local Classifieds mock — CVE-2008-6302 (Site_Admin auth bypass).

CLASSIFIEDS_MODE:
  vuln      Site_Admin/admin.php serves the administration panel without a session.
  vuln_pwform  same, the panel page also carries a change-password form.
  patched   Site_Admin/admin.php asks for the administrator password (login form,
            same page title).
  redirect  Site_Admin/admin.php redirects to a login page (302).
  catchall  every path answers 200 with the panel title (front-end catch-all) — TN.
CLASSIFIEDS_DIR: install prefix (default /localclassifieds/classifieds; "" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CLASSIFIEDS_MODE", "patched")
DIR = os.environ.get("CLASSIFIEDS_DIR", "/localclassifieds/classifieds").rstrip("/")

PANEL = """<html>
<head>
<title>Classifieds Administration</title>
<link rel="stylesheet" href="admin.css" type="text/css">
</head>
<body>
<table width="100%" border="0"><tr><td class="header">Site Administration</td></tr></table>
<table width="180" border="0">
<tr><td><a href="admin.php?action=listings">Manage Listings</a></td></tr>
<tr><td><a href="admin.php?action=categories">Manage Categories</a></td></tr>
<tr><td><a href="admin.php?action=members">Manage Members</a></td></tr>
<tr><td><a href="admin.php?action=settings">Site Settings</a></td></tr>
<tr><td><a href="admin.php?action=logout">Logout</a></td></tr>
</table>
%PWFORM%</body>
</html>
"""

PWFORM = """<form method="post" action="admin.php?action=password">
Change admin password: <input type="password" name="newpass"> <input type="submit" value="Save">
</form>
"""

LOGIN = """<html>
<head>
<title>Classifieds Administration</title>
</head>
<body>
<form method="post" action="admin.php">
<table border="0">
<tr><td>Username:</td><td><input type="text" name="username"></td></tr>
<tr><td>Password:</td><td><input type="password" name="password"></td></tr>
<tr><td colspan="2"><input type="submit" value="Login"></td></tr>
</table>
</form>
</body>
</html>
"""


PANEL_PLAIN = PANEL.replace("%PWFORM%", "")
PANEL_PW = PANEL.replace("%PWFORM%", PWFORM)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        admin = DIR + "/Site_Admin/admin.php"
        if MODE == "catchall":
            self._send(200, PANEL_PLAIN)
        elif path == admin and MODE == "vuln":
            self._send(200, PANEL_PLAIN)
        elif path == admin and MODE == "vuln_pwform":
            self._send(200, PANEL_PW)
        elif path == admin and MODE == "redirect":
            self._send(302, "", extra={"Location": DIR + "/Site_Admin/login.php"})
        elif path == admin or path == DIR + "/Site_Admin/login.php":
            self._send(200, LOGIN)
        elif path in ("/", DIR + "/", DIR + "/index.php"):
            self._send(200, "<html><head><title>Local Classifieds</title></head><body>Classifieds</body></html>")
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
