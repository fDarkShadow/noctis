#!/usr/bin/env python3
# Mock for Flashlight Free Edition 1.0 (ringsworld.com PHP messaging script):
#   CVE-2009-4204 — read.php 'id' SQL injection
#   CVE-2009-4205 — admin.php 'action' local file inclusion (directory traversal)
#
# Vulnerable code, as quoted in the original advisory (exploit-db 8856):
#   read.php : $id = $_GET['id'];
#              mysql_query("SELECT * FROM inbox WHERE msg_id='$id' AND msg_to='$user_id'");
#   admin.php: $inc = $_GET['action']; include ("admin/".$inc.".php");
# The advisory's PoC fills a 9-column UNION SELECT and reads columns 6-8 back
# from the page; the include needs a NUL byte (PHP < 5.3.4) to drop ".php".
#
# FL_MODE
#   vuln    : both flaws as above — the SQL emulation evaluates
#             CONCAT(0x<hex>,a*b,0x<hex>) columns of a 9-column UNION and
#             prints columns 5-7; the include resolves "admin/<action>" (cut
#             at the NUL byte) relative to the install directory.
#   patched : id cast to int (no row), action checked against a whitelist.
#   reflect : patched, but read.php echoes the raw id back in its error page —
#             the SQL feed must not take the echoed expression for a result.
#   blanket : admin.php prints /etc/passwd on every request — the include
#             feed's absent-file control must keep it from being reported.
# FL_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
# FL_DIR
#   install folder, default "/flash" (the advisory's layout); every other path 404s.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FL_MODE", "patched")
OS = os.environ.get("FL_OS", "linux")
DIR = os.environ.get("FL_DIR", "/flash")
if OS.startswith("windows"):
    BASE = "c:/inetpub/wwwroot" + DIR
else:
    BASE = "/var/www/html" + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n[operating systems]\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}

HEAD = "<html><head><title>Flashlight - Free Edition</title></head><body>\n"
FOOT = "\n<p>Powered by Flashlight Free Edition</p></body></html>"
SQL_ERR = ("You have an error in your SQL syntax; check the manual that corresponds to "
           "your MySQL server version for the right syntax to use near '%s' at line 1")


def split_cols(s):
    cols, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            cols.append(cur.strip())
            cur = ""
        else:
            cur += ch
    cols.append(cur.strip())
    return cols


def eval_col(c):
    m = re.fullmatch(r"(?i)concat\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\)", c)
    if m:
        return (bytes.fromhex(m.group(1)).decode() + str(int(m.group(2)) * int(m.group(3)))
                + bytes.fromhex(m.group(4)).decode())
    return c


def read_page(raw_id):
    """Emulates SELECT * FROM inbox WHERE msg_id='<id>' AND msg_to='' on an empty inbox."""
    if MODE != "vuln":
        if MODE == "reflect":
            return HEAD + "<p>Message %s was not found.</p>" % raw_id + FOOT
        return HEAD + "<p>Message not found.</p>" + FOOT
    if "'" not in raw_id:
        return HEAD + "<p>Message not found.</p>" + FOOT
    m = re.fullmatch(r"(?is)[^']*'\s+union\s+(?:all\s+)?select\s+(.*?)\s*--\s.*", raw_id)
    if not m:
        return HEAD + SQL_ERR % (raw_id.split("'", 1)[1] + "' AND msg_to=''") + FOOT
    cols = split_cols(m.group(1))
    if len(cols) != 9:
        return HEAD + "The used SELECT statements have a different number of columns" + FOOT
    vals = [eval_col(c) for c in cols]
    return (HEAD + "<h2>%s</h2>\n<div class=\"msg\">%s</div>\n<small>%s</small>"
            % (vals[4], vals[5], vals[6]) + FOOT)


def include(action):
    """include("admin/".$action.".php") — pre-5.3.4 PHP cuts the path at a NUL byte."""
    path = ("admin/" + action + ".php").split("\0", 1)[0].replace("\\", "/")
    if OS.startswith("windows"):
        full = posixpath.normpath("/" + (BASE[2:] + "/" + path).lower().lstrip("/"))
        return FILES.get("c:" + full), path
    return FILES.get(posixpath.normpath(BASE + "/" + path)), path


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
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path == DIR + "/read.php":
            self._send(200, read_page(q.get("id", "")))
        elif parts.path == DIR + "/admin.php":
            action = q.get("action", "")
            if MODE == "blanket":
                self._send(200, HEAD + PASSWD + FOOT)
            elif MODE == "vuln":
                content, path = include(action)
                if content is None:
                    self._send(200, HEAD + "<br />\n<b>Warning</b>:  include(%s) "
                               "[function.include]: failed to open stream: No such file or "
                               "directory in <b>%s/admin.php</b> on line <b>12</b><br />\n"
                               % (path, BASE) + FOOT)
                else:
                    self._send(200, HEAD + content + FOOT)
            else:
                if action in ("", "users", "messages", "settings"):
                    self._send(200, HEAD + "<h2>Administration</h2>" + FOOT)
                else:
                    self._send(200, HEAD + "<p>Invalid action.</p>" + FOOT)
        elif parts.path in (DIR + "/", DIR + "/index.php"):
            self._send(200, HEAD + "<form action=\"login.php\" method=\"post\"></form>" + FOOT)
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
