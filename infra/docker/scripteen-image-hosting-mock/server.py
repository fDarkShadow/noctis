#!/usr/bin/env python3
"""Scripteen Free Image Hosting Script mock — CVE-2009-4987 (cookgid cookie auth bypass).

SCRIPTEEN_MODE:
  vuln      2.3: admin/ trusts the cookgid cookie when there is no session —
            cookgid=1 gets the dashboard, anything else a redirect to logout.php.
  patched   2.4: admin/ needs a server-side session — every cookie is redirected.
  open      admin/ serves the dashboard to everyone (no cookie check at all) — TN:
            the cookie is not what grants access, the control sees the page too.
  catchall  every path answers the dashboard page — TN.
  vuln_nofooter  vuln, "Powered by" footer removed from every page.
SCRIPTEEN_DIR: install prefix (default "" = web root).
"""
import os
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SCRIPTEEN_MODE", "patched")
NOFOOTER = MODE == "vuln_nofooter"
if NOFOOTER:
    MODE = "vuln"
DIR = os.environ.get("SCRIPTEEN_DIR", "").rstrip("/")
VERSION = "2.4" if MODE == "patched" else "2.3"

FOOTER = ('<div id="footer">Powered by <a href="http://www.scripteen.com/">'
          'Scripteen Free Image Hosting Script</a> V %s</div>' % VERSION) if not NOFOOTER else ""

LOGIN = """<html>
<head><title>Free Image Hosting - Login</title></head>
<body>
<h2>Member Login</h2>
<form method="post" action="login.php">
Username: <input type="text" name="uname" id="uname"><br>
Password: <input type="password" name="pass" id="pass"><br>
<input type="submit" value="Login">
</form>
%s
</body>
</html>
""" % FOOTER

PANEL = """<html>
<head><title>Admin Control Panel</title></head>
<body>
<h1>Admin Control Panel</h1>
<table>
<tr><td>Total Members</td><td>42</td></tr>
<tr><td>Total images</td><td>1337</td></tr>
<tr><td>Total galleries</td><td>17</td></tr>
</table>
<a href="members.php">Members</a> | <a href="images.php">Images</a> | <a href="logout.php">Logout</a>
%s
</body>
</html>
""" % FOOTER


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

    def _cookgid(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except Exception:
            return ""
        return c["cookgid"].value if "cookgid" in c else ""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, PANEL)
            return
        if path in (DIR + "/admin/", DIR + "/admin/index.php"):
            if MODE == "open" or (MODE == "vuln" and self._cookgid() == "1"):
                self._send(200, PANEL)
            else:
                # header("Location: logout.php"); exit;
                self._send(302, "", extra={"Location": "logout.php"})
        elif path == DIR + "/login.php":
            self._send(200, LOGIN)
        elif path in (DIR + "/", DIR + "/index.php"):
            self._send(200, "<html><head><title>Free Image Hosting</title></head><body>Upload</body>%s</html>" % FOOTER)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
