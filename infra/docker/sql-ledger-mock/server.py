#!/usr/bin/env python3
"""SQL-Ledger mock — CVE-2009-4402 (admin.pl open without a root password) and the
SQL-Ledger <= 2.8.24 version check (CVE-2009-3580..3584).

Reproduces the request handling of SQL-Ledger's admin.pl / login.pl
(bin/mozilla/admin.pl, bin/mozilla/pw.pl, bin/mozilla/login.pl of the
upstream 2.8.24 and 3.0.00 releases):

  * <dir>/login.pl          login screen, "<h1 class=login ...>Version X.Y.Z"
  * <dir>/admin.pl          admin login screen ("SQL-Ledger X.Y.Z Administration")
  * <dir>/admin.pl?action=A check_password(): when the "root login" password is
                            set, a missing or wrong password gives the getpassword
                            page; when it is empty (the default after install),
                            any password passes and action A runs:
                              2.x list_users / login  -> user list panel
                              3.x list_datasets / login -> dataset list panel
                              unknown sub -> 500 (Perl "Undefined subroutine")

Environment:
  SL_MODE     vuln     root password empty (default install)
              patched  root password set ("noctissecret")
              catchall every path answers the 2.x panel (front-end catch-all, TN)
  SL_VERSION  version string shown (default 2.8.24 for vuln, 2.8.25 for patched)
  SL_DIR      install prefix (default /sql-ledger; "/" or "" = web root)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SL_MODE", "patched")
VERSION = os.environ.get("SL_VERSION", "2.8.24" if MODE == "vuln" else "2.8.25")
DIR = os.environ.get("SL_DIR", "/sql-ledger").rstrip("/")
ROOT_PASSWORD = "noctissecret" if MODE == "patched" else ""
V3 = int(VERSION.split(".")[0]) >= 3

HEAD = """Content-Type: text/html

<head>
  <title>%s</title>
  <META NAME="robots" CONTENT="noindex,nofollow" />
  <LINK REL="stylesheet" HREF="css/sql-ledger.css" TYPE="text/css" TITLE="SQL-Ledger stylesheet">
</head>
"""

LOGIN_SCREEN = """
<body class=login onload="jsp(); sf()">
<center>
<table class=login border=3 cellpadding=20>
  <tr>
    <td class=login align=center><a href="http://www.sql-ledger.org" target=_blank><img src=images/sql-ledger.gif border=0></a>
<h1 class=login align=center>Version %s
</h1>
<p>
<form method=post action=login.pl>
      <table width=100%%>
        <tr>
          <td align=center>
            <table>
              <tr>
                <th align=right>Name</th>
                <td><input class=login name=login size=30 value=></td>
              </tr>
              <tr>
                <th align=right>Password</th>
                <td><input class=login type=password name=password size=30></td>
              </tr>
            </table>
            <br>
            <input type=submit name=action value="Login">
          </td>
        </tr>
      </table>
<input type=hidden name=path value=bin/mozilla>
</form>
    </td>
  </tr>
</table>
</body>
</html>
"""

ADMIN_LOGIN = """
<body class=admin onload="sf()">
<div align=center>
<a href="http://www.sql-ledger.org"><img src=images/sql-ledger.gif border=0 target=_blank></a>
<h1 class=login>Version %s<p>Administration</h1>
<form method=post action="admin.pl">
<table>
  <tr>
    <th>Password</th>
    <td><input type=password name=password></td>
    <td><input type=submit class=submit name=action value="Login"></td>
  </tr>
<input type=hidden name=action value=login>
<input type=hidden name=path value=bin/mozilla>
</table>
</form>
<a href=http://www.sql-ledger.org target=_blank>SQL-Ledger website</a>
</div>
</body>
</html>
"""

GETPASSWORD = """
<body onload="sf()">
<form method=post action=admin.pl>
<table>
  <tr>
    <th align=right>Password</th>
    <td><input type=password name=password value="" size=30></td>
    <td><input type=submit class=submit value="Continue"></td>
  </tr>
</table>
<input type=hidden name=action value="%s">
<input type=hidden name=path value="bin/mozilla">
</form>
</body>
</html>
"""

USERS_PANEL = """
<body class=admin>
<form method=post action=admin.pl>
<table width=100%>
  <tr>
  <tr class=listheading>
    <th>SQL-Ledger Accounting Administration</th>
  </tr>
  <tr size=5></tr>
  <tr>
    <td>
      <table width=100%>
        <tr class=listheading><th>Login</th>
<th>Name</th>
<th>Company</th>
<th>Driver</th>
<th>Host</th>
<th>Dataset</th>
<th>Templates</th>
        </tr>
        <tr class=listrow1><td><a href=admin.pl?action=edit&login=demo&path=bin/mozilla>demo</a></td>
<td>Demo User</td>
<td>Demo Company</td>
<td>Pg</td>
<td>localhost</td>
<td>demo</td>
<td>demo</td>
        </tr>
      </table>
    </td>
  </tr>
  <tr>
    <td><hr size=3 noshade></td>
  </tr>
</table>
<input type=hidden name=path value=bin/mozilla>
<br><input type=submit class=submit name=action value="Add User">
<input type=submit class=submit name=action value="Change Admin Password">
<input name=action type=submit class=submit value="Pg Database Administration">
<input type=submit class=submit name=action value="Lock System">
<input type=submit class=submit name=action value="Logout">
</form>
Click on login name to edit!
</body>
</html>
"""

DATASETS_PANEL = """
<body class=admin>
<form method=post action=admin.pl>
<table width=100%>
  <tr class=listheading>
    <th>SQL-Ledger Administration</th>
  </tr>
  <tr size=5></tr>
  <tr>
    <td>
      <table width=100%>
        <tr class=listheading><th>Dataset</th>
<th>Company</th>
<th width=1%>Locked</th>
<th>Driver</th>
<th>User</th>
<th>Host</th>
        </tr>
        <tr class=listrow1><td><a href=admin.pl?action=edit&dbname=demo&path=bin/mozilla&company=Demo&locked=>demo</a></td>
<td>Demo</td>
<td align=center></td>
<td>Pg</td>
<td>sql-ledger</td>
<td>localhost</td>
        </tr>
      </table>
    </td>
  </tr>
  <tr>
    <td><hr size=3 noshade></td>
  </tr>
</table>
<input type=hidden name=path value=bin/mozilla>
               <input name=dbdriver type=radio class=radio value="Pg" checked>Pg&nbsp;
<p>
<input type=submit class=submit name=action value="Add Dataset">
<input type=submit class=submit name=action value="Change Password">
<input type=submit class=submit name=action value="Lock System">
<input type=submit class=submit name=action value="Logout">
</form>
</body>
</html>
"""


def cgi_page(title, body, ua=True):
    # The CGI prints its own "Content-Type" line followed by the page; SL/Form.pm
    # header() prints the <head> block only when HTTP_USER_AGENT is set.
    if not ua:
        return "\n" + body
    return (HEAD % title).split("\n\n", 1)[1] + body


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

    def _form(self):
        parts = urlsplit(self.path)
        data = ""
        if self.command == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            data = self.rfile.read(n).decode("latin-1") if n else ""
        # admin.pl: a query string replaces the POST body.
        if parts.query:
            data = parts.query
        form = {k: v[0] for k, v in parse_qs(data, keep_blank_values=True).items()}
        return parts.path, form

    def _users_panel(self, ua=True):
        return cgi_page("SQL-Ledger Accounting Administration - SQL-Ledger Version", USERS_PANEL, ua)

    def handle_any(self):
        path, form = self._form()
        ua = bool(self.headers.get("User-Agent"))

        if MODE == "catchall":
            self._send(200, self._users_panel())
            return

        if path not in (DIR + "/login.pl", DIR + "/admin.pl"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        # Top-level login.pl/admin.pl: without path= (or terminal=) the terminal
        # comes from HTTP_USER_AGENT; with none (and no TERM in a CGI) the
        # script answers "Unknown terminal".
        if not ua and not form.get("path") and not form.get("terminal"):
            self._send(200, "\nUnknown terminal\n")
            return

        if path == DIR + "/login.pl":
            self._send(200, cgi_page("SQL-Ledger Version", LOGIN_SCREEN % VERSION, ua))
            return

        action = form.get("action", "").lower().replace(" ", "_")
        if not action:
            self._send(200, cgi_page("SQL-Ledger %s Administration - SQL-Ledger Version" % VERSION,
                                     ADMIN_LOGIN % VERSION, ua))
            return

        if action != "logout" and ROOT_PASSWORD:
            if form.get("password", "") != ROOT_PASSWORD:
                self._send(200, cgi_page("SQL-Ledger Version", GETPASSWORD % action, ua))
                return

        if action == "logout":
            self._send(200, cgi_page("SQL-Ledger Version", "<body>You are logged out</body>", ua))
        elif V3 and action in ("list_datasets", "login"):
            self._send(200, cgi_page("SQL-Ledger Administration - SQL-Ledger Version", DATASETS_PANEL, ua))
        elif not V3 and action in ("list_users", "login"):
            self._send(200, self._users_panel(ua))
        else:
            # &{ $locale->findsub($form->{action}) } on an unknown sub: the CGI dies.
            self._send(500, "<html><head><title>500 Internal Server Error</title></head>"
                            "<body><h1>Internal Server Error</h1></body></html>")

    def do_GET(self):
        self.handle_any()

    def do_POST(self):
        self.handle_any()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
