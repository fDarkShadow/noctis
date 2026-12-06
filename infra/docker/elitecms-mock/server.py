#!/usr/bin/env python3
"""eliteCMS 1.01 mock — index.php 'page' SQL injection (CVE-2008-4046).

eliteCMS 1.0 / 1.01 (never fixed upstream) runs, in
includes/functions.php get_page_settings(),
    SELECT * FROM pages WHERE id = '<raw $_GET['page']>'
and confirm_query() dies with
    Database Query failed !<br>Check Database Settings.<br><mysql_error()>
on a failed query (error text as quoted in the public advisories). Pages show
a "Powered by Elite CMS" footer; admin/login.php is titled
"eliteCMS - The Lightweight CMS".

The SQL engine is emulated: the value is pasted between single quotes; a
breaking quote followed by
    AND extractvalue(1,concat(0x7e,<a>*<b>)) AND '1'='1
raises "XPATH syntax error: '~<a*b>'" (MySQL >= 5.1 / MariaDB), any other
breaking quote raises a syntax error "near '<rest of the query>'".

Modes (ELITE_MODE):
  vuln         magic_quotes_gpc off, MySQL 5.1+.
  mysql50      as vuln, but the database has no EXTRACTVALUE (MySQL 5.0).
  magicquotes  magic_quotes_gpc on: the quote is escaped, no injection.
  patched      hardened install: page cast to an integer, errors not shown.
  numeric      as vuln, but the lookup is unquoted (WHERE id = <page>), as the
               1.0 advisory's quote-less exploit suggests.
  reflect      honeypot: eliteCMS pages that print a fake SQL syntax error
               quoting the raw page value for every request, without
               evaluating anything (the source check's false-positive case).
ELITE_DIR (default "") is the install directory, e.g. "/elitecms".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("ELITE_MODE", "patched")
BASE = os.environ.get("ELITE_DIR", "").rstrip("/")

PAGES = {"1": "Home", "2": "About Us", "3": "Contact"}

PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head><title>{title}</title></head>
<body>
<div id="content"><h1>{title}</h1><p>Welcome to our website.</p></div>
<div id="footer">Copyright &copy; 2008 | Powered by <a href="http://elitecms.net/">Elite CMS</a></div>
</body>
</html>
"""

LOGIN = """<html>
<head><title>eliteCMS - The Lightweight CMS</title></head>
<body>
<h2>Elite CMS 1.01 Admin Control Panel</h2>
<form action="login.php" method="post">
User Name: <input type="text" name="user_name" /><br />
Password: <input type="password" name="password" /><br />
<input type="submit" name="submit" value="Login" />
</form>
</body>
</html>
"""

DIE = "Database Query failed !<br>Check Database Settings.<br>"
XPATH_NUM = re.compile(r"^-?\d+\s+AND\s+extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)
XPATH = re.compile(r"^\s*AND\s+extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)\s+AND\s+'1'='1$", re.I)


def addslashes(s):
    return s.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"').replace("\0", "\\0")


def first_breaking_quote(value):
    """Index of the first quote in value that ends the SQL string literal."""
    i = 0
    while i < len(value):
        c = value[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            return i
        i += 1
    return -1


def run_numeric(value):
    """Return (title, error) for SELECT * FROM pages WHERE id = <value>."""
    m = XPATH_NUM.match(value)
    if m:
        return None, "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    q = value.find("'")
    if q >= 0:
        return None, ("You have an error in your SQL syntax; check the manual that corresponds "
                      "to your MySQL server version for the right syntax to use near '%s' at line 1" % value[q:q + 80])
    if re.fullmatch(r"-?\d+", value):
        return PAGES.get(value), None
    m = re.match(r"-?\d*([A-Za-z_]\w*)", value)
    if m:
        return None, "Unknown column '%s' in 'where clause'" % value.lstrip("-")
    return None, ("You have an error in your SQL syntax; check the manual that corresponds "
                  "to your MySQL server version for the right syntax to use near '%s' at line 1" % value[:80])


def run_query(value):
    """Return (title, error) for SELECT * FROM pages WHERE id = '<value>'."""
    q = first_breaking_quote(value)
    if q < 0:
        return PAGES.get(value.replace("\\", "")), None
    rest = value[q + 1:]
    m = XPATH.match(rest)
    if m:
        if MODE == "mysql50":
            return None, "FUNCTION elite.extractvalue does not exist"
        return None, "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    return None, ("You have an error in your SQL syntax; check the manual that corresponds "
                  "to your MySQL server version for the right syntax to use near '%s'' at line 1" % rest[:80])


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

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        params = dict(parse_qsl(url.query, keep_blank_values=True))
        if path == BASE + "/admin/login.php":
            return self._send(200, LOGIN)
        if path not in (BASE + "/", BASE + "/index.php"):
            return self._send(404, "<h1>Not Found</h1>")
        page = params.get("page", "1")
        if MODE == "reflect":
            return self._send(200, DIE + "You have an error in your SQL syntax near '%s'' at line 1" % page)
        if MODE == "patched":
            m = re.match(r"\s*-?\d+", page)
            title = PAGES.get(str(int(m.group(0)))) if m else None
            return self._send(200, PAGE.format(title=title or ""))
        if MODE == "magicquotes":
            page = addslashes(page)
        title, err = run_numeric(page) if MODE == "numeric" else run_query(page)
        if err:
            return self._send(200, DIE + err)
        return self._send(200, PAGE.format(title=title or ""))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
