#!/usr/bin/env python3
"""PlaySMS mock — CVE-2004-2263 (fr_left.php vc2 cookie SQL injection).

Reproduces web/fr_left.php, web/index.php and valid() of web/lib/function.php from the
upstream release tarballs (sourceforge.net/projects/playsms, "playsms-old-unsafe-archive-
files", versions 0.4 to 0.7.1 share the same valid() and fr_left.php):

    $ticket   = $_COOKIE[vc1];
    $username = $_COOKIE[vc2];
    $db_query = "SELECT ticket FROM tblUser WHERE username='$username'";
    ... if ($ticket && $db_row[ticket] && ($ticket==$db_row[ticket])) return 1;

fr_left.php calls valid() and, when it fails, forcelogout(): clears vc1/vc2 and answers
302 Location: error.php. Otherwise it renders the menu frame, starting with
"<b>Hello $username..</b>" (the raw vc2 cookie).

The query runs for real on an in-memory SQLite tblUser, built from the cookie exactly as
PHP concatenates it (PHP url-decodes cookie values, "+" included).

  PLAYSMS_MODE=vuln     0.7 — cookie concatenated as-is; menu with "User's Menu:".
  PLAYSMS_MODE=vuln06   0.6 — same sink, older menu ("Menu:", no "User's Menu").
  PLAYSMS_MODE=patched  0.7.1 — init.php escapes every cookie when magic_quotes_gpc is Off
                        (pl_addslashes; its MSSQL form '' is used here, the SQLite
                        equivalent of MySQL's \\'): the injection stays a string literal.
  PLAYSMS_BASE          install directory ("" = web root, e.g. "/playsms").
  PLAYSMS_DROP_REFUSED  when set, a refused session gets no reply at all (the socket is
                        closed): exercises the feed's "control got no reply" branch.

The menus below are shortened: the feed only matches the "Hello" line and the logout link.
"""
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("PLAYSMS_MODE", "patched")
BASE = os.environ.get("PLAYSMS_BASE", "").rstrip("/")
ADMIN_TICKET = "5f4dcc3b5aa765d61d8327deb882cf99"

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE tblUser (uid INTEGER, username TEXT, password TEXT, ticket TEXT, status INTEGER)")
DB.execute("INSERT INTO tblUser VALUES (1, 'admin', 'admin', ?, 2)", (ADMIN_TICKET,))

HEADER = """<html>
<head>
<title>PlaySMS</title>
<meta name=\\"author\\" content=\\"http://playsms.sourceforge.net\\">
<link rel=stylesheet type=text/css href=common.css>
</head>
<script language=javascript src=common.js></script>

<body>
"""

INDEX = HEADER + """<form action=login.php method=POST>
<table width=200 cellpadding=1 cellspacing=2 border=0>
<tr><td>Username</td><td><input type=text name=username size=10></td></tr>
<tr><td>Password</td><td><input type=password name=password size=10></td></tr>
<tr><td colspan=2><input type=submit class=button value=Login></td></tr>
</table>
</form>

<br><br>
<h2>Dont forget to stop by at:</h2>
<li><a href=http://playsms.sourceforge.net target=_blank>http://playsms.sourceforge.net</a></li>
</body>
</html>
"""

MENU_07 = """
    <p><b>Hello {user}..</b>
    <p>
    <h2>User's Menu:</h2>
    <li><a href=user.php target=_top>Mobile phone list (Home)</a></li>
    <li><a href=menu.php?inc=dir_create&op=create target=fr_right>Create group</a></li>
    <li><a href=menu.php?inc=phone_add&op=add target=fr_right>Add mobiles number</a></li>
    <li><a href=menu.php?inc=send_sms&op=sendsmstopv target=fr_right>Send SMS 1 by 1</a></li>
    <li><a href=menu.php?inc=send_sms&op=sendsmstogr target=fr_right>Send SMS to group</a></li>
    <p>
    <h2>Features:</h2>
    <li><a href=menu.php?inc=sms_board&op=sms_board_add target=fr_right>Add SMS board</a></li>
    <li><a href=menu.php?inc=sms_board&op=sms_board_list target=fr_right>List/Edit/Delete SMS boards</a></li>
    <p>
    <li><a href=logout.php target=_top>Logout</a></li>
"""

MENU_06 = """
    <p><b>Hello {user}..</b>
    <p>
    <h2>Menu:</h2>
    <li><a href=user.php target=_top>Mobile phone list (Home)</a></li>
    <li><a href=menu.php?inc=dir_create&op=create target=fr_right>Create group</a></li>
    <li><a href=menu.php?inc=send_sms&op=sendsmstopv target=fr_right>Send SMS 1 by 1</a></li>
    <p>
    <li><a href=logout.php target=_top>Logout</a></li>
"""


def php_cookies(header):
    """$_COOKIE as PHP builds it: split on ';', url-decode the values."""
    out = {}
    for part in (header or "").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        if k and k not in out:
            out[k] = unquote_plus(v.strip())
    return out


def valid(cookies):
    ticket = cookies.get("vc1", "")
    username = cookies.get("vc2", "")
    if MODE == "patched":
        ticket = ticket.replace("'", "''")
        username = username.replace("'", "''")
    query = "SELECT ticket FROM tblUser WHERE username='%s'" % username
    try:
        row = DB.execute(query).fetchone()
    except sqlite3.Error:
        row = None  # dba_query() swallows DB errors and returns ""
    return bool(ticket and row and row[0] and ticket == row[0]), username


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/4.3.8")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if BASE and not path.startswith(BASE + "/"):
            return self._send(404, "<h1>Not Found</h1>")
        page = path[len(BASE):]
        if page in ("/", "/index.php"):
            return self._send(200, INDEX)
        if page == "/fr_left.php":
            ok, username = valid(php_cookies(self.headers.get("Cookie")))
            if not ok and os.environ.get("PLAYSMS_DROP_REFUSED"):
                self.close_connection = True
                return
            if not ok:
                return self._send(302, "", extra=(
                    ("Set-Cookie", "vc1=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT"),
                    ("Set-Cookie", "vc2=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT"),
                    ("Location", "error.php"),
                ))
            menu = MENU_06 if MODE == "vuln06" else MENU_07
            # fr_left.php echoes $_COOKIE[vc2] unescaped
            return self._send(200, HEADER + menu.format(user=username) + "</body>\n</html>\n")
        if page == "/error.php":
            return self._send(200, HEADER + "<p>You have been logged out or your session expired.</p></body></html>")
        return self._send(404, "<h1>Not Found</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
