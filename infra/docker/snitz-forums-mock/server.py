#!/usr/bin/env python3
"""Mock for CVE-2003-0286 — Snitz Forums 2000 register.asp SQL injection.

Reproduces register.asp of Snitz Forums 2000 3.3.03 (sf2k_v33_03.zip):
GET register.asp shows the "read the disclaimer first" page with the Snitz
footer (forum.snitz.com link); POST register.asp?mode=DoIt runs, in order,
    SELECT M_NAME  FROM FORUM_MEMBERS WHERE M_NAME  = '<Trim(Name)>'
    (validation: Name chars, Password, Email format, Homepage prefix)
    SELECT M_EMAIL FROM FORUM_MEMBERS WHERE M_EMAIL = '<Trim(Email)>'   (SNITZ_UNIQUE_EMAIL=1)
for real on an in-memory SQLite table holding the admin account, and prints the
"There Was A Problem With Your Details" error list. A database error stops the
page like IIS/ASP does: HTTP 500 with the JET error '80040e14' text. With an
empty error list the account is "inserted" (kept in memory).

Modes (SNITZ_MODE):
  vuln     3.3.03 — Name and Email concatenated raw into the queries.
  patched  3.4.03+ — both passed through chkString(..., "SQLString"): quotes doubled.

members.asp (CVE-2010-4826 / CVE-2010-4827, 3.4.07): GET members.asp?mode=search&M_NAME=<prefix>
runs  SELECT M_NAME FROM FORUM_MEMBERS WHERE (M_NAME LIKE '<M_NAME>%')  for real and lists the
matches as pop_profile.asp links; the value is also printed into a hidden input. In patched
mode quotes are doubled and the value is HTML-encoded. SNITZ_FIX=sqli|xss patches only that
half in vuln mode (SNITZ_FIX=friend patches pop_send_to_friend.asp); SNITZ_LIST=0 hides the matching members (error text only); SNITZ_PAREN=0 drops the parenthesis around the LIKE clause.
pop_send_to_friend.asp (CVE-2009-4554, 3.4.07): GET pop_send_to_friend.asp?url=<v> prints the
value raw into the message textarea (patched: HTML-encoded).
Options: SNITZ_DIR (default /forum) install dir; SNITZ_LANG=de translates the
messages (only the database-error path stays recognisable); SNITZ_UNIQUE_EMAIL=0
skips the e-mail lookup.
"""
import os
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SNITZ_MODE", "patched")
VULN = MODE == "vuln"
BASE = os.environ.get("SNITZ_DIR", "/forum").rstrip("/")
LANG = os.environ.get("SNITZ_LANG", "en")
FIX = os.environ.get("SNITZ_FIX", "")
LIST = os.environ.get("SNITZ_LIST", "1") == "1"
PAREN = os.environ.get("SNITZ_PAREN", "1") == "1"
UNIQUE_EMAIL = os.environ.get("SNITZ_UNIQUE_EMAIL", "1") == "1"

MSG = {
    "en": {
        "problem": "There Was A Problem With Your Details",
        "name_used": "UserName already in Use, Please Choose Another",
        "mail_used": "Email Address already in use, Please Choose Another",
        "no_pass": "You must choose a Password",
        "bad_mail": "You Must enter a valid email address",
        "bad_url": "You Must prefix your URL with <b>http://</b> or <b>https://</b>",
        "bad_chars": "You may not use any of these chars in your username  !#$%^&*()=+{}[]|\\;:/?>,< ",
    },
    "de": {
        "problem": "Es gab ein Problem mit Ihren Angaben",
        "name_used": "Benutzername bereits vergeben, bitte w&auml;hlen Sie einen anderen",
        "mail_used": "E-Mail-Adresse bereits vergeben, bitte w&auml;hlen Sie eine andere",
        "no_pass": "Sie m&uuml;ssen ein Passwort w&auml;hlen",
        "bad_mail": "Sie m&uuml;ssen eine g&uuml;ltige E-Mail-Adresse angeben",
        "bad_url": "Ihre URL muss mit <b>http://</b> oder <b>https://</b> beginnen",
        "bad_chars": "Folgende Zeichen sind im Benutzernamen nicht erlaubt  !#$%^&*()=+{}[]|\\;:/?>,< ",
    },
}[LANG]

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE FORUM_MEMBERS (M_NAME TEXT, M_EMAIL TEXT, M_PASSWORD TEXT)")
DB.execute("INSERT INTO FORUM_MEMBERS VALUES ('admin', 'admin@example.com', 'x')")

HEAD = ('<html><head><title>Snitz Forums 2000</title></head>\n'
        '<body bgcolor="white"><table width="100%" border=0><tr><td>'
        '<font face="Verdana, Arial, Helvetica" size="2"><img src="icon_folder_open.gif" '
        'border="0">&nbsp;<a href="default.asp">All Forums</a><br>'
        '<a href="policy.asp">Registration Rules and Policies Agreement</a></font>'
        '</td></tr></table>\n')
FOOTER = ('<table width="100%"><tr><td align="right"><font size="1">'
          '<a href="http://forum.snitz.com"><acronym title="Powered By: Snitz Forums 2000 '
          'Version 3.3.03">Snitz Forums 2000</acronym></a></font></td></tr></table>'
          '</body></html>\n')


class AspDbError(Exception):
    pass


def chk_sql(s):
    """chkString(..., "SQLString") of 3.4.x: double the single quotes."""
    return s.replace("'", "''")


def lookup(column, value):
    value = value.strip()
    if not VULN:
        value = chk_sql(value)
    sql = f"SELECT {column} FROM FORUM_MEMBERS WHERE {column} = '{value}'"
    try:
        return bool(DB.execute(sql).fetchall())
    except sqlite3.Error:
        raise AspDbError(f"Syntax error in string in query expression '{column} = '{value}''.")


def members_search(prefix):
    if not VULN or FIX == "sqli":
        prefix = chk_sql(prefix)
    cond = f"M_NAME LIKE '{prefix}%'"
    sql = f"SELECT M_NAME FROM FORUM_MEMBERS WHERE {'(' + cond + ')' if PAREN else cond}"
    try:
        return [r[0] for r in DB.execute(sql).fetchall()]
    except sqlite3.Error:
        raise AspDbError(f"Syntax error in string in query expression '{cond}'.")


def email_field(s):
    at = s.find("@", 1)
    if at < 0:
        return False
    dot = s.find(".", at + 2)
    return dot >= 0 and dot + 1 < len(s)


def valid_name(s):
    return not any(c in s for c in "!#$%^&*()=+{}[]|\\;:/?>,<")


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

    def _route(self):
        path = urllib.parse.urlsplit(self.path)
        if path.path != BASE + "/register.asp":
            return None, None
        return path, urllib.parse.parse_qs(path.query)

    def _members(self):
        path = urllib.parse.urlsplit(self.path)
        if path.path != BASE + "/members.asp":
            return False
        qs = urllib.parse.parse_qs(path.query, keep_blank_values=True)
        name = qs.get("M_NAME", [""])[0]
        try:
            rows = members_search(name) if qs.get("mode", [""])[0] == "search" else []
        except AspDbError as e:
            self._send(500, HEAD + '<font face="Arial" size=2>\n<p>Microsoft JET Database '
                       "Engine</font> <font face=\"Arial\" size=2>error '80040e14'</font>\n<p>\n"
                       f'<font face="Arial" size=2>{e}</font>\n<p>\n'
                       f'<font face="Arial" size=2>{BASE}/members.asp</font>'
                       '<font face="Arial" size=2>, line 291</font>\n')
            return True
        shown = name
        if not VULN or FIX == "xss":
            shown = (name.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                     .replace('"', "&quot;"))
        links = "".join(f'<tr><td><a href="pop_profile.asp?mode=display&id={i + 1}">{r}</a></td></tr>'
                        for i, r in enumerate(rows) if LIST) or "<tr><td>No Members Found</td></tr>"
        self._send(200, HEAD + f'<form action="members.asp" method="get">'
                   f'<input type="hidden" name="M_NAME" value="{shown}"></form>\n'
                   f"<table>{links}</table>\n" + FOOTER)
        return True

    def _friend(self):
        path = urllib.parse.urlsplit(self.path)
        if path.path != BASE + "/pop_send_to_friend.asp":
            return False
        url = urllib.parse.parse_qs(path.query, keep_blank_values=True).get("url", [""])[0]
        if not VULN or FIX == "friend":
            url = (url.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                   .replace('"', "&quot;"))
        self._send(200, HEAD + '<form action="pop_send_to_friend.asp?mode=DoIt" method="post">'
                   '<textarea name="Msg" rows="6" cols="40">I thought you might be interested '
                   f"in this: {url}</textarea></form>\n" + FOOTER)
        return True

    def do_GET(self):
        if self._members() or self._friend():
            return
        path, qs = self._route()
        if path is None:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")
            return
        self._send(200, HEAD + '<p align=center>You must first read the disclaimer/privacy '
                   'statement by clicking on &quot;<a href="policy.asp">register</a>&quot; '
                   'link in the main forum window.</p>\n' + FOOTER)

    def do_POST(self):
        path, qs = self._route()
        if path is None:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")
            return
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in urllib.parse.parse_qs(
            self.rfile.read(n).decode("latin-1"), keep_blank_values=True).items()}
        if qs.get("mode", [""])[0] != "DoIt":
            return self.do_GET()
        g = lambda k: form.get(k, "")
        errs = []
        try:
            if g("Name").strip() == "":
                errs.append("You must choose a UserName")
            if lookup("M_NAME", g("Name")):
                errs.append(MSG["name_used"])
            if not valid_name(g("Name")):
                errs.append(MSG["bad_chars"])
            if g("Password").strip() == "":
                errs.append(MSG["no_pass"])
            if not email_field(g("Email")):
                errs.append(MSG["bad_mail"])
            hp = g("Homepage").lower()
            if hp and not (hp.startswith("http://") or hp.startswith("https://")):
                errs.append(MSG["bad_url"])
            if UNIQUE_EMAIL and lookup("M_EMAIL", g("Email")):
                errs.append(MSG["mail_used"])
        except AspDbError as e:
            self._send(500, HEAD + '<font face="Arial" size=2>\n<p>Microsoft JET Database '
                       "Engine</font> <font face=\"Arial\" size=2>error '80040e14'</font>\n<p>\n"
                       f'<font face="Arial" size=2>{e}</font>\n<p>\n'
                       f'<font face="Arial" size=2>{BASE}/register.asp</font>'
                       '<font face="Arial" size=2>, line 83</font>\n')
            return
        if errs:
            items = "".join(f"<li>{x}</li>" for x in errs)
            self._send(200, HEAD + f'<p align=center><font size="3">{MSG["problem"]}</font></p>\n'
                       f"<table align=center border=0><tr><td><ul>{items}</ul></td></tr></table>\n"
                       '<p align=center><a href="JavaScript:history.go(-1)">Go Back To Enter Data'
                       "</a></p>\n" + FOOTER)
            return
        DB.execute("INSERT INTO FORUM_MEMBERS VALUES (?, ?, ?)",
                   (g("Name"), g("Email"), g("Password")))
        self._send(200, HEAD + "<p align=center>Registration Complete!</p>\n" + FOOTER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
