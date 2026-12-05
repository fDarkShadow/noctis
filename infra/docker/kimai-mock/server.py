#!/usr/bin/env python3
"""Kimai 0.9.x mock — unprotected db_restore.php backup utility (CVE-2013-10033).

Kimai's db_restore.php creates, deletes and restores in-database snapshots of
every Kimai table ("kimai_bak_<timestamp>_*"). Up to the 2013-03-05 fix
(commit 44d04a6, first released in 0.9.3) it had no access control at all: a
GET renders the snapshot list with the restore / delete / create backup
buttons, and a POST with submit=<button label> runs that action. The fix asks
for the installation's password salt first: without the db_restore_authCode
cookie the page shows an "Authentication required" form with a salt field and
no backup controls.

The HTML below is copied from core/db_restore.php (styles shortened), English
language file.

Modes (KIMAI_MODE):
  vuln      before the fix: backup list + buttons served to anyone.
  vuln_nocomments  as vuln, behind a front end that strips HTML comments.
  patched   0.9.3 and later: salt login form.
KIMAI_DIR (default "") is the install directory, e.g. "/kimai".
KIMAI_BACKUPS (default 1) is how many snapshots the list shows.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("KIMAI_MODE", "patched")
VULN = MODE in ("vuln", "vuln_nocomments")
BASE = os.environ.get("KIMAI_DIR", "").rstrip("/")
BACKUPS = int(os.environ.get("KIMAI_BACKUPS", "1"))

HEAD = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN"
	"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html>
<head>
	<meta http-equiv="Content-type" content="text/html; charset=utf-8">
  <meta name="robots" value="noindex,nofollow" />
	<title>Kimai Backup Restore Utility</title>
	<style type="text/css" media="screen">
		body {
		    background: #46E715 url('grfx/ki_twitter_bg.jpg') no-repeat;
		    font-family: sans-serif;
		    color:#333;
		}
	</style>
</head>
<body>
<div class="warn">This backup restore utility is not yet tested! Use at your own risk!</div>
<div class="main">
"""

CAUTION = ("These backups are actually snapshots! Meaning they still live within the very "
           "same database as your actual Kimai work data. Backups via this utility are NO "
           "substitution for real backups on a physically different data medium. There are "
           "plenty of tools for database backups available on the web ;)")


def vuln_page():
    rows = ""
    now = int(time.time())
    for i in range(BACKUPS):
        stamp = now - 86400 * (i + 3)
        value = time.strftime("%d. %b %Y - %H:%M:%S", time.localtime(stamp))
        rows += f"""  <p class="label_checkbox">
  <input type="checkbox" id="{value} " name="dates[]" value="{stamp}">
  <label for="{value}">{value}</label>
  </p>
"""
    return (HEAD + "<h1>Available backups:</h1>"
            + '<form method="post" accept-charset="utf-8">'
            + rows + """
<p class="submit">
<input type="submit" name="submit" value="recover"> <!-- restore -->
<input type="submit" name="submit" value="delete"> <!-- delete -->
<input type="submit" name="submit" value="create backup"> <!-- backup -->
</p>

</form>
<a href="index.php">Login</a>
<p class="caution">""" + CAUTION + """</p>
</div>

</body>
</html>""")


def patched_page():
    return (HEAD + '<form method="post" accept-charset="utf-8">'
            + "<h1>Authentication required</h1>"
            + '<p class="caution">To prevent unauthorized persons from creating, deleting or '
              "restoring backups you need to give the password salt stored in "
              "include/autoconf.php. It only consists of letters and numbers.</p>"
            + '<input type="text" name="salt"/>'
            + '<input type="submit" name="submit" value="Login"/>'
            + """

</form>
  <br/>
<a href="index.php">Login</a>
<p class="caution">""" + CAUTION + """</p>
</div>
</body>
</html>""")


LOGIN = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<title>Kimai Login</title>
</head>
<body>
<form action="index.php?a=checklogin" name="form1" method="post">
<input type="text" name="name" id="kimaiusername" />
<input type="password" name="password" id="kimaipassword" />
<button type="submit"></button>
</form>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in (BASE + "/", BASE + "/index.php"):
            self._send(200, LOGIN)
        elif path == BASE + "/db_restore.php":
            # A POST runs nothing here: the feed only ever reads the page.
            page = vuln_page() if VULN else patched_page()
            if MODE == "vuln_nocomments":
                page = re.sub(r"\s*<!--.*?-->", "", page)
            self._send(200, page)
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
