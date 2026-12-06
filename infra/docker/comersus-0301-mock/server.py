#!/usr/bin/env python3
"""Comersus BackOffice Lite mock — CVE-2005-0301 (installer final step grants an admin session).

Comersus BackOffice Lite 6.0 / 6.0.1 (classic ASP on IIS) ships
comersus_backoffice_install10.asp, the "Final Step" page of its installation wizard.
Requested directly, it prints "Installation complete" and marks the visitor's ASP session
as an administrator, so every BackOffice page (comersus_backoffice_settingsModifyForm.asp,
"Modify Store Settings") opens without a password. The fix is to delete the file.

  COMERSUS_MODE=vuln        install10 answers and grants the admin session
  COMERSUS_MODE=patched     install10 deleted (404); admin pages redirect to the login page
  COMERSUS_MODE=open        vuln, but the settings page is served to anyone (no session check)
  COMERSUS_MODE=installonly install10 answers but its session does not open the admin pages
  COMERSUS_DIR              install directory (default /comersus/backofficeLite, "/" = web root)
  COMERSUS_EXTRA_COOKIE     when set, also sent as a second Set-Cookie AFTER the ASP session one

IIS behaviour kept: a request without a known ASPSESSIONID cookie gets a new one
(Set-Cookie: ASPSESSIONIDxxxxxxxx=...; path=/).
"""
import os
import secrets
import string
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("COMERSUS_MODE", "patched")
DIR = os.environ.get("COMERSUS_DIR", "/comersus/backofficeLite").rstrip("/")
EXTRA_COOKIE = os.environ.get("COMERSUS_EXTRA_COOKIE", "")
SESSIONS = {}  # session value -> {"admin": bool}
COOKIE_NAME = "ASPSESSIONID" + "".join(secrets.choice(string.ascii_uppercase) for _ in range(8))

INSTALL10 = """<html>
<head>
<title>Comersus BackOffice Lite - Installation Wizard</title>
<link rel="stylesheet" href="../includes/style.css" type="text/css">
</head>
<body>
<table width="600" border="0" align="center">
<tr><td><img src="images/backofficelite.gif"></td></tr>
<tr><td><b>Installation Wizard - Final Step</b></td></tr>
<tr><td>
<br>Installation complete.
<br>Remember to delete all installation files (comersus_backoffice_install*.asp) from your server.
<br><br><a href="comersus_backoffice_menu.asp">Go to BackOffice menu</a>
</td></tr>
</table>
</body>
</html>
"""

SETTINGS = """<html>
<head>
<title>Comersus BackOffice Lite</title>
<link rel="stylesheet" href="../includes/style.css" type="text/css">
</head>
<body>
<table width="100%" border="0">
<tr><td class="title">Basic Admin Utility</td></tr>
</table>
<br><b>Modify Store Settings</b><br>
<form method="post" action="comersus_backoffice_settingsModifyExec.asp" name="settingsForm">
<table>
<tr><td>Store name</td><td><input type="text" name="pStoreName" value="Comersus Sophisticated Cart"></td></tr>
<tr><td>Currency sign</td><td><input type="text" name="pCurrencySign" value="$"></td></tr>
<tr><td>Admin email</td><td><input type="text" name="pEmailAdmin" value="admin@example.test"></td></tr>
<tr><td colspan="2"><input type="submit" value="Modify"></td></tr>
</table>
</form>
<a href="comersus_backoffice_menu.asp">Menu</a> | <a href="comersus_backoffice_logout.asp">Log out</a>
</body>
</html>
"""

LOGIN = """<html>
<head><title>Comersus BackOffice Lite</title></head>
<body>
<b>Basic Admin Utility</b> - please log in<br>
<form method="post" action="comersus_backoffice_indexExec.asp">
User <input type="text" name="adminName"><br>
Password <input type="password" name="adminPassword"><br>
<input type="submit" value="Login">
</form>
</body>
</html>
"""

NOT_FOUND = """<html><head><title>The page cannot be found</title></head>
<body><h1>The page cannot be found</h1>
The page you are looking for might have been removed, had its name changed, or is temporarily unavailable.
<hr><p>HTTP Error 404 - File or directory not found.<br>Internet Information Services (IIS)</p>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/5.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _session(self):
        raw = self.headers.get("Cookie", "") or ""
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE_NAME and v in SESSIONS:
                return v, False
        sid = "".join(secrets.choice(string.ascii_uppercase) for _ in range(24))
        SESSIONS[sid] = {"admin": False}
        return sid, True

    def _send(self, code, body, sid=None, new=False, location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        if location:
            self.send_header("Location", location)
        if sid and new:
            self.send_header("Set-Cookie", "%s=%s; path=/" % (COOKIE_NAME, sid))
            if EXTRA_COOKIE:
                self.send_header("Set-Cookie", EXTRA_COOKIE + "; path=/")
        self.send_header("Cache-control", "private")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        page = path[len(DIR) + 1:] if path.startswith(DIR + "/") else None
        if page is None:
            return self._send(404, NOT_FOUND)
        page = page.lower()
        if page == "comersus_backoffice_install10.asp" and MODE in ("vuln", "open", "installonly"):
            sid, new = self._session()
            if MODE != "installonly":
                SESSIONS[sid]["admin"] = True
            return self._send(200, INSTALL10, sid, new)
        if page == "comersus_backoffice_settingsmodifyform.asp":
            sid, new = self._session()
            if MODE == "open" or SESSIONS[sid]["admin"]:
                return self._send(200, SETTINGS, sid, new)
            return self._send(302, "<head><title>Object moved</title></head><body><h1>Object Moved</h1>"
                              "This object may be found <a HREF=\"comersus_backoffice_index.asp\">here</a>.</body>",
                              sid, new, location="comersus_backoffice_index.asp")
        if page in ("comersus_backoffice_index.asp", ""):
            sid, new = self._session()
            return self._send(200, LOGIN, sid, new)
        return self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
