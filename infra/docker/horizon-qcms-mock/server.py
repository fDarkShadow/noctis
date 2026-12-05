#!/usr/bin/env python3
"""Horizon QCMS 4.0 mock — lib/functions/d-load.php path traversal
(CVE-2013-7138) and download.php 'category' SQL injection (CVE-2013-7139).

Horizon QCMS 4.0 as first released (before the 2013-12-25 security patch that
became 4.1):
  * lib/functions/d-load.php opens the file named by the `start` GET parameter
    with fopen() and streams it back, so `start=../../config.php` returns the
    PHP source of the site's config.php (MySQL credentials).
  * download.php renders the site template; its {sub_category} tag passes the
    raw `category` GET parameter into
      SELECT * FROM <site>_navigation WHERE category ='<category>' AND
      relation ='<category>' and subarticle ='0' ORDER BY id ASC;
    and prints every row as <li><a href="index.php?page=<navigation>&category=
    <category>...">
    <span><description></span></a></li>. The navigation table has six columns
    (id, navigation, description, category, relation, subarticle), so a
    six-column UNION SELECT shows its values in the menu.
The patched release replaces d-load.php with a JavaScript alert ("Due to
security issues we have disabled this function.") and wraps category in
intval().

The SQL engine is emulated: only a UNION SELECT whose columns are
concat(0x<hex>,<a>*<b>,0x<hex>) (or plain integers) is evaluated. Canned files
only — the host is never read.

Modes (QCMS_MODE):
  vuln     both flaws present.
  patched  Horizon QCMS 4.1 / 4.0 + security patch.
  blanket  honeypot: d-load.php returns the fake config.php and a passwd for
           ANY start value (absent-file control trap); download.php reflects
           the raw query string in the page (reflection trap).
QCMS_DIR (default "") is the install directory, e.g. "/qcms".
QCMS_CONFIG (default "config.php") is the name of the canned config file.
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("QCMS_MODE", "patched")
BASE = os.environ.get("QCMS_DIR", "").rstrip("/")

# Web root of the install, as seen by fopen() from lib/functions/.
WEBROOT = "/var/www/html" + BASE
SCRIPT_DIR = WEBROOT + "/lib/functions"

FAKE_CONFIG = """<?php
# config.php

# Copyright (c) 2006, 2011 ReFri Software / Internet Publication
# All rights reserved.

error_reporting(E_ALL ^ E_NOTICE);


$user = "qcms"; // your mysql username 
$password = "NoctisMockSecret1"; // your mysql password 
$host = "localhost"; 
$dbname = "qcms"; // this is your mysql database 
$mysql = "mysqli"; // this is the mysql driver, default is now mysqli
$disk_cache = "no"; // this is for future releases of Horizon QCMS.
$site_id = "horizon"; // this is the site id that will be used to install the MySQL tables.
?>
"""
FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
# QCMS_CONFIG renames the canned config file (e.g. "config.inc.php") so that
# ../../config.php is absent and the feed's /etc/passwd fallback is exercised.
CONFIG_NAME = os.environ.get("QCMS_CONFIG", "config.php")
FILES = {WEBROOT + "/" + CONFIG_NAME: FAKE_CONFIG, "/etc/passwd": FAKE_PASSWD}

PATCHED_DLOAD = ("<script language =\"javascript\">alert(\"Due to security issues we have "
                 "disabled this function.\");</script><script language =\"javascript\">"
                 "history.go(-1);</script>")

NAV_ROWS = [  # id, navigation, description, category, relation, subarticle
    ("2", "2", "News", "1", "1", "0"),
    ("3", "3", "Contact", "1", "1", "0"),
]

PAGE = """<html>
<head>
<title>Welcome</title>
<meta name="description" content="Welcome">
</head>
<body>
<table width="900" border="0" align="center">
  <tr><td><ul id="navigation">
        <li id="current"><a id="current" href="index.php?page=1&category=0&from=1"><span>Home</span></a></li>
      </ul></td></tr>
  <tr><td><ul id="subcategory">
        {sub_category}
      </ul></td></tr>
  <tr><td>{text}</td></tr>
  <tr><td><pre>Powered by Horizon QCMS 3.5 </pre></td></tr>
</table>
</body>
</html>
"""
ARTICLE = ("<table border='0'><tr><td valign='top'>This is the first article on your website"
           "<br><a href='login.php'>Click here to login and then you'll be able to create your "
           "first article</a><br><br>Powered by Horzon QCMS 2006-2011<br><p>P.s. don't forget "
           "to change this page</td></tr></table>")

NOT_FOUND = ("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n"
             "<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n"
             "<p>The requested URL was not found on this server.</p>\n</body></html>\n")

# Advisory shape (`... -- -`) and the comment-free shape whose derived table
# supplies the relation / subarticle columns the rest of the real query reads.
UNION = re.compile(r"'\s*union\s+(?:all\s+)?select\s+(.+?)\s*(?:--\s|from\s+\(select\s+''\s+relation\s*,"
                   r"\s*'0'\s+subarticle\)\s*x\s+where\s+'1'\s*=\s*'1\s*$)", re.I | re.S)
CONCAT = re.compile(r"concat\(0x([0-9a-f]*),(\d+)\*(\d+),0x([0-9a-f]*)\)$", re.I)


def sql_value(col):
    col = col.strip()
    m = CONCAT.match(col)
    if m:
        return (bytes.fromhex(m.group(1)).decode("latin-1") + str(int(m.group(2)) * int(m.group(3)))
                + bytes.fromhex(m.group(4)).decode("latin-1"))
    if re.fullmatch(r"\d+", col):
        return col
    return None


def split_columns(sel):
    """Split a SELECT list on top-level commas (not inside parentheses)."""
    cols, depth, cur = [], 0, ""
    for ch in sel:
        if ch == "," and depth == 0:
            cols.append(cur)
            cur = ""
            continue
        depth += (ch == "(") - (ch == ")")
        cur += ch
    cols.append(cur)
    return cols


def nav_rows(category):
    """Rows the vulnerable sub_category() query returns for a raw category."""
    if category is None:
        category = "0"
    if "'" not in category:
        return [r for r in NAV_ROWS if r[3] == category]
    m = UNION.search(category + " ")
    if not m:
        return []  # SQL syntax error: @mysqli_query() fails silently, empty menu
    cols = [sql_value(c) for c in split_columns(m.group(1))]
    if len(cols) != 6 or None in cols:
        return []  # column-count mismatch / unsupported expression: query error
    return [tuple(cols)]


def render_nav(rows):
    out = ""
    for _id, navigation, description, cat, relation, _sub in rows:
        out += ("\n\t\t\t\t\t\t<li><a href=\"index.php?page=" + navigation + "&category=" + cat
                + "&from=" + navigation + "&cat=" + cat + "\"><span>" + description
                + "</span></a></li>")
    return out.replace("\t", " ")


def d_load(start):
    if MODE == "blanket":
        return FAKE_CONFIG + FAKE_PASSWD
    path = posixpath.normpath(start if start.startswith("/") else posixpath.join(SCRIPT_DIR, start))
    if path in FILES:
        return FILES[path]
    return ("<br />\n<b>Warning</b>:  fopen(" + start + "): failed to open stream: No such file or "
            "directory in <b>" + SCRIPT_DIR + "/d-load.php</b> on line <b>40</b><br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Server", "Apache/2.2.22 (Ubuntu)")
        self.send_header("X-Powered-By", "PHP/5.3.10-1ubuntu3.9")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        if not path.startswith(BASE + "/"):
            self._send(404, NOT_FOUND)
            return
        rel = path[len(BASE):]
        if rel in ("/", "/index.php"):
            self._send(200, PAGE.replace("{sub_category}", render_nav(nav_rows("0")))
                       .replace("{text}", ARTICLE))
            return
        if rel == "/lib/functions/d-load.php":
            if MODE == "patched":
                self._send(200, PATCHED_DLOAD)
            else:
                self._send(200, d_load(q.get("start", "")))
            return
        if rel == "/download.php":
            if MODE == "vuln":
                nav = render_nav(nav_rows(q.get("category")))
            elif MODE == "blanket":
                nav = render_nav(nav_rows("0")) + "<!-- " + parts.query + " -->"
            else:  # patched: intval(category)
                cat = q.get("category", "0")
                m = re.match(r"\s*[+-]?\d+", cat)
                nav = render_nav(nav_rows(str(int(m.group(0))) if m else "0"))
            self._send(200, PAGE.replace("{sub_category}", nav).replace("{text}", ""))
            return
        self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
