#!/usr/bin/env python3
"""Zen Cart 1.3.8a admin mock — password_forgotten.php PATH_INFO auth bypass
(CVE-2009-2254 admin/sqlpatch.php, CVE-2009-2255 admin/record_company.php).

Zen Cart <= 1.3.8a, admin/includes/init_includes/init_admin_auth.php, only
skips the login redirect when basename($PHP_SELF) is password_forgotten.php.
$PHP_SELF includes PATH_INFO, so /admin/sqlpatch.php/password_forgotten.php
runs sqlpatch.php without a session. 1.3.9 (and the 2009 security patch)
redirects any password_forgotten.php URL with more than one ".php" to login.

sqlpatch.php?action=execute (POST query_string) splits the text on "\\r\\n"
(the released file's own line ending, used as a literal $linebreak),
runs every ";"-terminated statement (empty ones are counted, not executed),
then shows "<N> statements processed." in the admin message stack. A failed
query dies in queryFactory::show_error() with
    <div class="systemError"><errno> <error><br />in:<br />[<sql>]<br />...
record_company.php?action=new shows the image upload form
(<input type="file" name="record_company_image"  size="50" >).

The SQL engine is emulated: "SELECT EXTRACTVALUE(1,CONCAT(0x7e,<a>*<b>))"
raises "1105 XPATH syntax error: '~<a*b>'" (MySQL >= 5.1 / MariaDB).

Modes (ZENCART_MODE):
  vuln     Zen Cart 1.3.8a, MySQL 5.1+.
  mysql50  as vuln, but the database has no EXTRACTVALUE (MySQL 5.0).
  patched  Zen Cart 1.3.9: the bypass URL redirects to login.php.
  reflect  honeypot: a page echoing the posted query_string and a fixed
           "1 statements processed." line, without running anything.
ZENCART_DIR (default "") is the install directory, e.g. "/zencart".

extras/curltest.php (CVE-2009-4321): the vulnerable script runs curl_exec() on
the "url" parameter and prints the result, so file:///etc/passwd is returned.
Served in every mode except "patched" (404, script removed). ZENCART_CURL
picks the host: "linux" (default), "windows" (win.ini / boot.ini only) or
"blanket" (honeypot: passwd text for any url, even a missing file).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("ZENCART_MODE", "patched")
BASE = os.environ.get("ZENCART_DIR", "").rstrip("/")
ADMIN = BASE + "/admin/"
CURL_HOST = os.environ.get("ZENCART_CURL", "linux")
CURL_FILES = {
    "linux": {"etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"},
    "windows": {"windows/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n",
                "boot.ini": "[boot loader]\r\ntimeout=30\r\n"},
}

HEAD = """<!doctype html public "-//W3C//DTD HTML 4.01 Transitional//EN">
<html dir="ltr" lang="en">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">
<title>Zen Cart!</title>
<link rel="stylesheet" type="text/css" href="includes/stylesheet.css">
</head>
<body>
<!-- header //-->
<table border="0" width="100%" cellspacing="0" cellpadding="0">
  <tr><td><img src="images/logo.gif" border="0" alt="Zen Cart:: the art of e-commerce" title=" Zen Cart:: the art of e-commerce "></td></tr>
</table>
"""
FOOT = """<!-- footer //-->
<table border="0" width="100%" cellspacing="10" cellpadding="2"><tr><td align="center" class="smallText">E-Commerce Engine Copyright &copy; 2003-2007 <a href="http://www.zen-cart.com" target="_blank">Zen Cart&trade;</a></td></tr></table>
</body>
</html>
"""

XPATH = re.compile(r"^SELECT EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+)\)\)\s*;?\s*$", re.I)


def message(cls, icon, text):
    return ('<table border="0" width="100%" cellspacing="0" cellpadding="2" class="messageBox">\n'
            f'  <tr>\n    <td class="{cls}"><img src="images/icons/{icon}.gif" border="0" alt="" title=""> '
            f'&nbsp;{text}</td>\n  </tr>\n</table>\n')


def execute_sql(text):
    """sqlpatch.php executeSql(): returns (statements, sql_echo, fatal_error)."""
    count, newline, echo = 0, "", ""
    # The released sqlpatch.php has CRLF line endings, so its literal
    # $linebreak is "\r\n": LF-only input stays one line.
    for line in text.split("\r\n"):
        line = line.strip().replace("`", "")
        if line == "" or line[0] in "#-":
            continue
        newline += line + " "
        if line.endswith(";"):
            stmt = newline.rstrip()
            if stmt.replace(";", "").strip() != "":
                m = XPATH.match(stmt)
                if m and MODE != "mysql50":
                    return count, echo, ("1105", f"XPATH syntax error: '~{int(m.group(1)) * int(m.group(2))}'", stmt)
                if m:
                    return count, echo, ("1305", "FUNCTION zencart.EXTRACTVALUE does not exist", stmt)
            count += 1
            echo += stmt + "<br />"
            newline = ""
    return count, echo, None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "zenAdminID=0123456789abcdef0123456789; path=/")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login_redirect(self):
        self._send(302, "", extra={"Location": f"http://{self.headers.get('Host', 'localhost')}{ADMIN}login.php"})

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        return dict(parse_qsl(raw, keep_blank_values=True))

    def _route(self, method):
        url = urlsplit(self.path)
        path, query = url.path, dict(parse_qsl(url.query, keep_blank_values=True))
        if path == BASE + "/extras/curltest.php" and MODE != "patched":
            target = query.get("url", "")
            if not target.startswith("file:///"):
                return self._send(200, HEAD + "<p>curl test: no url given</p>" + FOOT)
            name = target[len("file:///"):].lower()
            if CURL_HOST == "blanket":
                content = CURL_FILES["linux"]["etc/passwd"]
            else:
                content = CURL_FILES.get(CURL_HOST, {}).get(name)
            if content is None:
                return self._send(200, HEAD + "<p>curl error: couldn't open file</p>" + FOOT)
            return self._send(200, HEAD + "<pre>" + content + "</pre>" + FOOT)
        if not path.startswith(ADMIN):
            if path in (BASE + "/", BASE + "/index.php"):
                return self._send(200, HEAD + "<p>Welcome to the store.</p>" + FOOT)
            return self._send(404, "<h1>Not Found</h1>")
        page = path[len(ADMIN):]
        script = page.split("/", 1)[0]
        bypass = page.lower().endswith("/password_forgotten.php") and script.endswith(".php")

        if script == "login.php":
            return self._send(200, HEAD + '<form name="login" action="login.php?action=process" method="post">'
                              'Admin Username: <input type="text" name="admin_name"><br>'
                              'Admin Password: <input type="password" name="admin_pass"></form>' + FOOT)
        if script == "password_forgotten.php" and page == script:
            return self._send(200, HEAD + "<h1>Resend Password</h1>" + FOOT)
        if script not in ("sqlpatch.php", "record_company.php"):
            return self._send(404, "<h1>Not Found</h1>")
        # Every other admin page needs a session, unless the vulnerable
        # password_forgotten.php PATH_INFO check lets it through.
        if MODE == "patched" or not bypass:
            return self._login_redirect()

        if script == "sqlpatch.php":
            form = self._form() if method == "POST" else {}
            qs = form.get("query_string", "")
            if MODE == "reflect":
                return self._send(200, HEAD + message("messageStackSuccess", "success", "1 statements processed.")
                                  + f"<p>Query: {qs}</p>" + FOOT)
            msgs, results = "", ""
            if query.get("action") == "execute":
                if qs != "":
                    count, echo, err = execute_sql(qs)
                    if err:
                        num, text, stmt = err
                        body = (f'<div class="systemError">{num} {text}<br />in:<br />[{stmt}]<br />'
                                "If you were entering information, press the BACK button in your browser and "
                                "re-check the information you had entered to be sure you left no blank fields.<br /></div>")
                        return self._send(200, body)
                    if count > 0:
                        msgs = message("messageStackSuccess", "success", f"{count} statements processed.")
                    else:
                        msgs = message("messageStackError", "error", f"Failed: {count}")
                    results = f'<tr><td class="smallText"><strong>Query Results:</strong></td></tr><tr><td class="smallText">{echo}</td></tr>'
                else:
                    msgs = message("messageStackError", "error", "Error: Nothing to do - no query or query-file specified.")
            return self._send(200, HEAD + msgs + '<table border="0" width="100%"><tr><td class="pageHeading">SQL Query Executor</td></tr>'
                              + results + '<tr><form name="getquery" action="sqlpatch.php?action=execute" method="post">'
                              '<td><textarea name="query_string" wrap="soft" cols="80%" rows="10" id="sqlpatchKeyedQuery" class="sqlpatchKeyedQuery"></textarea></td>'
                              "</form></tr></table>" + FOOT)

        # record_company.php
        if MODE == "reflect":
            return self._send(200, HEAD + "<p>record_company_image</p>" + FOOT)
        box = ""
        if query.get("action") == "new":
            box = ('<form name="record_company" action="record_company.php?action=insert" method="post" enctype="multipart/form-data">'
                   "TEXT_NEW_INTRO<br><br>TEXT_RECORD_COMPANY_NAME<br>"
                   '<input type="text" name="record_company_name" size="32"  maxlength="32">'
                   '<br>TEXT_RECORD_COMPANY_IMAGE<br><input type="file" name="record_company_image"  size="50" >'
                   "</form>")
        return self._send(200, HEAD + '<table><tr><td class="pageHeading">HEADING_TITLE</td></tr>'
                          '<tr class="dataTableHeadingRow"><td class="dataTableHeadingContent">TABLE_HEADING_RECORD_COMPANY</td></tr>'
                          "</table>" + box + FOOT)

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
