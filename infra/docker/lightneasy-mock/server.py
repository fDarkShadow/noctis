#!/usr/bin/env python3
"""LightNEasy CMS mock — LightNEasy.php / index.php front controller, login().

Vulnerable code (LightNEasy 3.2.1, common.php login(), quoted by exploit-db 15060):
  SELECT * FROM lne_users WHERE handle="<$_POST['handle']>"
  -> row found and row.password == sha1($_POST['password']) -> session + Location redirect
  else "Login incorrect!".
Without a posted login, the "remember me" cookie branch runs:
  SELECT * FROM lne_users WHERE handle="<stripslashes/html_entity_decode($_COOKIE['userhandle'])>"
  -> row found and row.password == $_COOKIE['userpass'] -> session + Location redirect.
LightNEasy 3.2.5 (last release, GitHub yama/LightNEasy) htmlentities() the POST
handle but leaves the cookie branch as it was.
The query really runs, on an in-memory SQLite table (a broken query = no row).
PHP keeps running after header(), so a 302 reply still carries the page.

LIGHTNEASY_MODE:
  vuln     — 3.2.1: POST handle and userhandle cookie concatenated into the query.
  v325     — 3.2.5: POST handle html-escaped (quote -> &quot;), cookie still concatenated.
  patched  — hardened build: both inputs bound as query parameters (footer 3.2.5).
  denied   — vuln, but LightNEasy.php answers "Access Denied!" (index file = index.php).
  version_only — 3.2.1 footer, but both inputs bound (injection not confirmable): only
                 the version fallback can report it.
LIGHTNEASY_DIR: install directory prefix (default "/lne"; "" = web root).
"""
import hashlib
import html
import os
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LIGHTNEASY_MODE", "patched")
DIR = os.environ.get("LIGHTNEASY_DIR", "/lne")
VERSION = "3.2.1" if MODE in ("vuln", "denied", "version_only") else "3.2.5"
BOUND = MODE in ("patched", "version_only")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE lne_users ( id INTEGER NOT NULL PRIMARY KEY , handle VARCHAR(30) NOT NULL , "
           "password VARCHAR(40) NOT NULL , adminlevel INTEGER NOT NULL, ip VARCHAR(15) NOT NULL, "
           "datejoined VARCHAR(10) NOT NULL, email VARCHAR(50) NOT NULL, firstname VARCHAR(50), "
           "lastname VARCHAR(50), website VARCHAR(50), location VARCHAR(50))")
DB.execute("INSERT INTO lne_users VALUES (1, 'admin', ?, 5, '127.0.0.1', '1284990000', "
           "'admin@example.invalid', '', '', '', '')", (hashlib.sha1(b"Adm1nSecret").hexdigest(),))

PAGE = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml"><head>
<title>LightNEasy - Login</title>
<meta http-equiv='Content-Type' content='text/html; charset=utf-8' />
<meta name='generator' content='LightNEasy {ver}' />
<link rel='stylesheet' type='text/css' href='templates/lightneasy/style.css' />
<link rel='stylesheet' type='text/css' href='css/lightneasy.css' />
</head><body>
<div id="menu"><ul><li><a href="LightNEasy.php?page=index">Home</a></li></ul></div>
<div id="content"><p class="message">{msg}</p>
<form method="post" action="?do=login">
<table><tr><td>User&nbsp;name</td><td><input name="handle" type="text" size="8" maxlength="20" /></td></tr>
<tr><td>Password</td><td><input name="password" type="password" size="8" maxlength="20" /></td></tr>
<tr><td><input type="hidden" name="do" value="login" /></td><td><input type="submit" name="aaa" value="Login" /></td></tr></table>
</form></div>
<div id="footer">Copyright 2010 - <a href="http://lightneasy.org">LightNEasy {ver}</a></div>
</body></html>"""


def lookup(handle, bound):
    if bound:
        return DB.execute("SELECT * FROM lne_users WHERE handle=?", (handle,)).fetchone()
    try:
        return DB.execute('SELECT * FROM lne_users WHERE handle="' + handle + '"').fetchone()
    except sqlite3.Error:
        return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "PHPSESSID=0123456789abcdef0123456789abcdef; path=/")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = urllib.parse.unquote_plus(v.strip())
        return out

    def _handle(self, form):
        split = urllib.parse.urlsplit(self.path)
        entry = split.path[len(DIR):] if split.path.startswith(DIR) else None
        if entry not in ("/LightNEasy.php", "/index.php"):
            self._send(404, "<h1>Not Found</h1>")
            return
        if MODE == "denied" and entry == "/LightNEasy.php":
            self._send(200, "Access Denied!")
            return
        query = urllib.parse.parse_qs(split.query, keep_blank_values=True)
        msg = ""
        if query.get("do", [""])[0] == "login" and form.get("handle", [""])[0] != "":
            handle = form["handle"][0]
            if MODE in ("v325", "patched"):  # 3.2.5 htmlentities()
                handle = html.escape(handle, quote=True).replace("&#x27;", "'")
            row = lookup(handle, BOUND)
            pw = form.get("password", [""])[0]
            if row and row[2] == hashlib.sha1(pw.strip().encode()).hexdigest():
                extra = [("Set-Cookie", "userpass=" + hashlib.sha1(pw.strip().encode()).hexdigest()),
                         ("Set-Cookie", "userhandle=" + urllib.parse.quote(form["handle"][0])),
                         ("Location", "http://lightneasy.invalid" + DIR + "/")]
                self._send(302, PAGE.format(ver=VERSION, msg="Login Successfull"), extra)
                return
            msg = "Login incorrect!"
        else:
            cookies = self._cookies()
            user = cookies.get("userhandle", "")
            if user != "":
                user = html.unescape(user.replace("\\", ""))
                row = lookup(user, BOUND)
                if row and row[2] == cookies.get("userpass", ""):
                    self._send(302, PAGE.format(ver=VERSION, msg=""),
                               [("Location", "http://lightneasy.invalid" + DIR + "/")])
                    return
        self._send(200, PAGE.format(ver=VERSION, msg=msg))

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        self._handle(urllib.parse.parse_qs(raw, keep_blank_values=True))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
