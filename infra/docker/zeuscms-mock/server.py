#!/usr/bin/env python3
# Mock for ZeusCMS 0.2 — CVE-2010-0680 (index.php "page" local file inclusion)
# and CVE-2010-0681 (admin/backup.sql database dump served from the web root).
#
# The real ZeusCMS 0.2 (SourceForge zeuscms, ZeusCMSv02.zip) builds every page
# from index.php, which reads $page=$_GET['page'] and includes main.php; main.php
# prints `<td>\n    <div id="center_side">` and then does
#     if(!eregi("http",$page) && !eregi("ftp",$page) && !eregi("www",$page))
#       include "$page.php";
#     else
#       include "badboy.php";
# so any path without "http", "ftp" or "www" is included. A NUL byte (%00)
# cuts the ".php" suffix on PHP < 5.3.4 (magic_quotes_gpc off), and a
# php://filter/convert.base64-encode/resource=<x> wrapper (PHP >= 5.0) prints
# the base64 source of <x>.php whatever the PHP version.
# The release also ships admin/backup.sql, the dump admin/dump.php writes (one
# "CREATE TABLE <t>(" line per table, then "INSERT INTO <t> (" rows, and a
# "# Edited by basdog22 for ZeusCMS" trailer on dumps the admin makes).
#
# ZEUSCMS_MODE
#   vuln    : the code above; admin/backup.sql is served.
#   patched : page restricted to a bare page name ([A-Za-z0-9_]+, else the
#             badboy page) and admin/backup.sql deleted (404).
#   blanket : a tarpit that prints /etc/passwd and a ZeusCMS-like SQL dump on
#             every request — the feeds' absent-file controls must keep it
#             from being reported.
#   generic : another PHP app with an index.php?page= LFI and none of the
#             ZeusCMS page layout (behaves as vuln, bare body) — the LFI
#             feed's ZeusCMS gate must keep it from being reported.
#   honeypot: answers a fake /etc/passwd for any page ENDING in etc/passwd
#             (whatever the directories before it) — the LFI control path,
#             which ends with the same file, must keep it from being reported.
# ZEUSCMS_PHP
#   5 (default) : PHP 5.0–5.3.3 — NUL byte cuts the path, php://filter works.
#   modern      : PHP >= 5.3.4 — a path with a NUL byte is never included,
#                 php://filter still works (only the filter branch can fire).
#   4           : PHP 4 — no php://filter, NUL byte cuts the path (only the
#                 system-file branch can fire).
# ZEUSCMS_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
# ZEUSCMS_BACKUP
#   (unset)  : served in vuln/blanket modes, 404 in patched mode.
#   other    : admin/backup.sql is another product's SQL dump (no "ZeusCMS").
# ZEUSCMS_DIR
#   path of the ZeusCMS folder, default "/zeuscms"; every other path is 404.
import base64
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ZEUSCMS_MODE", "patched")
PHP = os.environ.get("ZEUSCMS_PHP", "5")
OS = os.environ.get("ZEUSCMS_OS", "linux")
BACKUP = os.environ.get("ZEUSCMS_BACKUP", "")
DIR = os.environ.get("ZEUSCMS_DIR", "/zeuscms")
if OS.startswith("windows"):
    APP_DIR = "c:/inetpub/wwwroot" + DIR
else:
    APP_DIR = "/var/www/html" + DIR

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
)
if OS == "windows":
    SYSFILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    SYSFILES = {"c:/boot.ini": BOOT_INI}
else:
    SYSFILES = {"/etc/passwd": PASSWD}

# Source of the app's own PHP files (abridged, same first lines as 0.2). Only
# php://filter prints it; a plain include runs it and prints nothing here.
INDEX_SRC = (
    "<?php\nsession_start();\nif($compression==\"ON\")\n{ob_start( 'ob_gzhandler' );}\n"
    "//error_reporting(E_ALL);\n$page=$_GET['page'];         ////////\n"
    "$nid=$_GET['nid'];           //\n$cid=$_GET['cid'];           //these are the get variables that exist in the whole site\n"
    "include \"db.php\";\ninclude \"config.php\";\n"
    "include \"meta.php\";\ninclude \"header.php\";\ninclude \"left.php\";\ninclude \"main.php\";\n"
    "include \"right.php\";\ninclude \"footer.php\";\n?>\n"
)
MAIN_SRC = (
    "<?php\necho\"<td>\n    <div id=\\\"center_side\\\">\";\n"
    "      if (isset($page))\n      {\n"
    "        if(!eregi(\"http\",$page) && !eregi(\"ftp\",$page) && !eregi(\"www\",$page))\n"
    "        {\n          include \"$page.php\";\n        }\n"
    "        else\n        {\n          include \"badboy.php\";\n        }\n      }\n?>\n"
)
APP_FILES = {"index.php": INDEX_SRC, "main.php": MAIN_SRC, "news.php": "<?php ?>",
             "badboy.php": "<?php ?>"}
NEWS_HTML = "<h2>Welcome to ZeusCMS</h2><p>The Greek CMS.</p>"
BADBOY_HTML = "<h2>Bad boy!</h2>"

BACKUP_SQL = (
    "CREATE TABLE blocks(left1 varchar(50)     ,left2 varchar(50)     ,center varchar(50)     ,);\n"
    "CREATE TABLE config(id int(11)  PRIMARY KEY  auto_increment ,title varchar(200)     ,slogan varchar(200)     ,);\n"
    "CREATE TABLE members(id int(11)  PRIMARY KEY  auto_increment ,nickname varchar(50)     ,email varchar(150)     ,password varchar(40)     usertype varchar(50)     ,);\n"
    "\n\n"
    "INSERT INTO blocks (left1,left2,center) VALUES('live.php','users.php','');\n"
    "INSERT INTO config (id,title,slogan) VALUES('1','ZeusCMS v0.2','The Greek CMS');\n"
    "INSERT INTO members (id,nickname,email,password,usertype) VALUES('1','admin','admin@example.invalid','00000000000000000000000000000000','Master');\n"
    "\n\n####################################################\n"
    "# SQL created with - MySQL online php table dump...#\n"
    "#       Edited by basdog22 for ZeusCMS             #\n"
    "####################################################\n"
)
OTHER_SQL = (
    "-- MySQL dump 10.13\n"
    "CREATE TABLE `wp_options` (\n  `option_id` bigint(20) unsigned NOT NULL AUTO_INCREMENT\n);\n"
    "INSERT INTO `wp_options` VALUES (1,'siteurl','http://example.invalid');\n"
)


def page_html(center):
    return (
        "<?xml version=\"1.0\" encoding=\"iso-8859-7\"?>\n"
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" "
        "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n"
        "<html xmlns=\"http://www.w3.org/1999/xhtml\" xml:lang=\"en\" lang=\"en\">\n"
        "<head>\n<title>ZeusCMS v0.2 - The Greek CMS</title>\n"
        "<link rel=\"stylesheet\" type=\"text/css\" href=\"themes/Cartoon/Cartoon.css\" />\n"
        "</head><body><table><tr><td><div id=\"left_side\">menu</div></td>"
        "<td>\n    <div id=\"center_side\">" + center + "</div>\n    </td>"
        "<td><div id=\"right_side\">blocks</div></td></tr></table>"
        "<div id=\"footer\">ZeusCMS v0.2<br />Is free software under GNU GPL.</div>"
        "</body></html>\n"
    )


def resolve(path):
    """Absolute normalised key for a path relative to the ZeusCMS folder."""
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = APP_DIR[2:].lower() + "/" + low
        return "c:" + posixpath.normpath("/" + full.lstrip("/"))
    if not p.startswith("/"):
        p = APP_DIR + "/" + p
    return posixpath.normpath("/" + p.lstrip("/"))


def app_file(key):
    base = resolve(APP_DIR + "/").rstrip("/") + "/"
    if key.lower().startswith(base.lower()):
        return APP_FILES.get(key[len(base):])
    return None


def include(target):
    """PHP include of target: returns what it prints, or "" when it fails."""
    if target.startswith("php://filter/"):
        if PHP == "4":
            return ""
        m = re.search(r"/resource=(.*)$", target)
        if not m or "convert.base64-encode" not in target:
            return ""
        src = app_file(resolve(m.group(1)))
        if src is None:
            src = SYSFILES.get(resolve(m.group(1)))
        if src is None:
            return ""
        return base64.b64encode(src.encode()).decode()
    key = resolve(target)
    if key in SYSFILES:
        return SYSFILES[key]
    src = app_file(key)
    if src is not None:
        return NEWS_HTML if key.endswith("/news.php") else ""
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if MODE == "blanket":
            if path.startswith(DIR + "/"):
                self._send(200, page_html(PASSWD) + "\n" + BACKUP_SQL)
            else:
                self._not_found()
            return

        if path == DIR + "/admin/backup.sql":
            if BACKUP == "other":
                self._send(200, OTHER_SQL, "text/plain")
            elif MODE == "vuln":
                self._send(200, BACKUP_SQL, "text/plain")
            else:
                self._not_found()
            return

        if path not in (DIR + "/", DIR + "/index.php"):
            self._not_found()
            return

        page = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "page":
                page = v
        if page is None:
            self._send(200, page_html(NEWS_HTML))
            return

        if MODE == "honeypot":
            fake = PASSWD if page.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, page_html(fake))
            return

        if MODE == "patched":
            if not re.fullmatch(r"[A-Za-z0-9_]+", page):
                self._send(200, page_html(BADBOY_HTML))
                return
        if re.search(r"http|ftp|www", page, re.I):
            self._send(200, page_html(BADBOY_HTML))
            return

        target = page + ".php"
        if "\0" in target:
            if PHP == "modern":
                # PHP >= 5.3.4: a path holding a NUL byte is never opened.
                self._send(200, page_html(""))
                return
            target = target.split("\0")[0]
        out = include(target)
        if MODE == "generic":
            self._send(200, "<html><body>" + out + "</body></html>")
            return
        self._send(200, page_html(out))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
