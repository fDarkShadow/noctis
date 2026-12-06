#!/usr/bin/env python3
"""vTiger CRM 4.x mock — CVE-2005-3822 (login form user_name SQL injection).

Reproduces index.php?module=Users&action=Authenticate of vtiger CRM 4.2 /
4.0.1 (Authenticate.php -> User::load_user() -> PearDatabase/ADOdb):

    SELECT * from users where user_name='$user_name' AND user_password='<crypt>'
    requireSingleResult(): exactly one row, else (0 rows, 2+ rows, SQL error)
        -> "User authentication failed" -> 302 Location: index.php
    row values go through to_html() (' " < > encoded, backslash kept)
    if (row user_hash != md5(password))
        UPDATE users SET user_hash='<md5>' where id='{row id}'   (dieOnError)
        -> SQL error: die("Error setting new hash for <user_name>:  Query Failed:
           <sql>::ADODB error <same>-><mysql error>")
    status != 'Inactive' -> loginhistory INSERT, 302 index.php?action=index&module=Home

Only the shapes the feed and a plain login produce are emulated: a quote-free
user name (no row), and "<x>' UNION SELECT v1,...,vN#" with N = the users table
column count, each v an integer, a 0x… hex literal or CONCAT(0x…,<int>*<int>,0x…).

VTIGER_MODE:
  vuln      4.2 (37-column users table) in the web root
  subdir40  4.0.1 (36 columns) under /vtigercrm/
  patched   4.2.4: user_name = to_html($_REQUEST['user_name']) -> the quote
            becomes &#039; and the injection never leaves the string

VTIGER_DB (vuln modes):
  mysql5    (default) MySQL >= 4.1.1: the forged id keeps its trailing
            backslash and the user_hash UPDATE dies with an SQL error
  mysql40   MySQL 4.0.x: a UNION column takes the type of the first SELECT,
            so the forged int id becomes 0, the UPDATE matches no row; the
            forged status 'Inactive' refuses the login and Authenticate.php
            stores the forged user_name in the session (login page shows it)

index.php renders the login page in place for an anonymous visitor (as 4.x
does) and keeps a PHPSESSID session holding login_user_name.
"""
import hashlib
import html
import os
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("VTIGER_MODE", "patched")
VULN = MODE in ("vuln", "subdir40")
PREFIX = "/vtigercrm" if MODE == "subdir40" else ""
NCOLS = 36 if MODE == "subdir40" else 37
VERSION = "4.0.1" if MODE == "subdir40" else ("4.2.4" if MODE == "patched" else "4.2")
STATUS_IDX = 22  # users.status
DB = os.environ.get("VTIGER_DB", "mysql5")
INT_COLS = (0,)  # users.id int(11)

SESSIONS = {}
LOCK = threading.Lock()

LOGIN_PAGE = (
    "<html><head><title>vtiger CRM - Commercial Open Source CRM</title></head><body>"
    "<img src='themes/blue/images/vtiger-crm.gif'>"
    "<form action=\"index.php\" method=\"post\" name=\"DetailView\" id=\"form\">"
    "<input type=\"hidden\" name=\"module\" value=\"Users\">"
    "<input type=\"hidden\" name=\"action\" value=\"Authenticate\">"
    "<input type=\"text\" size='20' name=\"user_name\"  value=\"{user}\">"
    "<input type=\"password\" name=\"user_password\" value=\"\">"
    "<input type=\"submit\" name=\"Login\" value=\"  Login  \"></form>"
    "<p>vtiger CRM " + VERSION + "</p></body></html>"
)

HEX = r"0x([0-9a-fA-F]+)"
CONCAT = re.compile(r"^CONCAT\(%s,(\d+)\*(\d+),%s\)$" % (HEX, HEX), re.I)


def sql_value(expr):
    """Evaluate one SELECT-list item; None when this mock cannot."""
    if re.fullmatch(r"\d+", expr):
        return expr
    m = re.fullmatch(HEX, expr)
    if m:
        return bytes.fromhex(m.group(1)).decode("latin-1")
    m = CONCAT.match(expr)
    if m:
        return (bytes.fromhex(m.group(1)).decode("latin-1")
                + str(int(m.group(2)) * int(m.group(3)))
                + bytes.fromhex(m.group(4)).decode("latin-1"))
    return None


def to_html(s):
    for k, v in (('"', "&quot;"), ("<", "&lt;"), (">", "&gt;"), ("& ", "&amp; "), ("'", "&#039;")):
        s = s.replace(k, v)
    return s


def login_query_rows(user_name):
    """Rows of the login SELECT, or None on an SQL error."""
    if "'" not in user_name:
        return []                       # no such user (plain wrong login)
    m = re.match(r"^[^']*' UNION SELECT (.*)#", user_name, re.S | re.I)
    if not m:
        return None                     # any other quote: syntax error
    items = [x.strip() for x in m.group(1).split(",")]
    # CONCAT(a,b,c) was split on its commas: re-join.
    cols, buf = [], []
    for it in items:
        buf.append(it)
        joined = ",".join(buf)
        if joined.count("(") == joined.count(")"):
            cols.append(joined)
            buf = []
    if buf or len(cols) != NCOLS:
        return None                     # "different number of columns"
    vals = [sql_value(c) for c in cols]
    if any(v is None for v in vals):
        return None
    return [vals]


def mysql40_typed(vals):
    """MySQL 4.0 UNION: values take the first SELECT's column types."""
    out = list(vals)
    for i in INT_COLS:
        m = re.match(r"\d+", out[i])
        out[i] = m.group(0) if m else "0"
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _session(self):
        m = re.search(r"PHPSESSID=([0-9a-f]+)", self.headers.get("Cookie") or "")
        with LOCK:
            if m and m.group(1) in SESSIONS:
                return m.group(1), SESSIONS[m.group(1)], False
            sid = secrets.token_hex(13)
            SESSIONS[sid] = {}
            return sid, SESSIONS[sid], True

    def _send(self, code, body, ct="text/html", location=None, sid=None):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if sid:
            self.send_header("Set-Cookie", "PHPSESSID=%s; path=/" % sid)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login_page(self, sess, sid):
        # Login.php: value="<?php echo $login_user_name ?>" (no escaping)
        user = sess.get("login_user_name", "admin")
        self._send(200, LOGIN_PAGE.replace("{user}", user), sid=sid)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path not in (PREFIX + "/", PREFIX + "/index.php"):
            self._send(404, "<h1>Not Found</h1>")
            return
        sid, sess, new = self._session()
        self._login_page(sess, sid if new else None)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path not in (PREFIX + "/", PREFIX + "/index.php"):
            self._send(404, "<h1>Not Found</h1>")
            return
        sid, sess, new = self._session()
        sid = sid if new else None
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True)
        get = lambda k: (form.get(k) or [""])[0]
        if get("module") != "Users" or get("action") != "Authenticate":
            self._login_page(sess, sid)
            return
        user_name, password = get("user_name"), get("user_password")
        if not VULN:
            user_name = to_html(user_name)
        focus_user = user_name
        rows = login_query_rows(user_name) if user_name and password else []
        authenticated = False
        if rows is not None and len(rows) == 1:
            vals = mysql40_typed(rows[0]) if DB == "mysql40" else rows[0]
            row = [to_html(v) for v in vals]
            user_hash = hashlib.md5(password.encode()).hexdigest()
            if row[3] != user_hash and row[0].endswith("\\"):
                sql = "UPDATE users SET user_hash='%s' where id='%s'" % (user_hash, row[0])
                msg = "Error setting new hash for %s:  Query Failed:%s::" % (row[1], sql)
                err = ("You have an error in your SQL syntax; check the manual that corresponds "
                       "to your MySQL server version for the right syntax to use near "
                       "''%s'' at line 1" % row[0])
                self._send(200, msg + "ADODB error " + msg + "->" + err, sid=sid)
                return
            focus_user = row[1]           # load_user() copies the row's fields
            authenticated = row[STATUS_IDX] != "Inactive"
        if authenticated:
            self._send(302, "", location="index.php?action=index&module=Home", sid=sid)
            return
        sess["login_user_name"] = focus_user
        self._send(302, "", location="index.php", sid=sid)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
