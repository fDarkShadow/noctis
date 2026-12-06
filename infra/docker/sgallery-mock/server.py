#!/usr/bin/env python3
"""Mock for CVE-2005-0377 — SGallery (PHP-Nuke module) imageview.php SQL injection.

Vuln (modules/Sgallery/imageview.php, SGallery 1.01, waraxe-2005-SA#039, no authentication):
    if ($idalbum) {
      $result = sql_query("select picture from ".$prefix."_SGalbums where idalbum=".$idalbum,$dbi);
    } elseif ($idimage) {
      $result = sql_query("select picture from ".$prefix."_SGimages where idimage=".$idimage,$dbi);
    }
    list($echo) = sql_fetch_row($result, $dbi);
    header ("Content-Type: image/jpeg");
    echo $echo;
PHP-Nuke's sql_layer runs @mysql_query (no error printed): a failed query only shows PHP's
mysql_fetch_row() warning (display_errors on), after which the image header cannot be sent.
A tiny evaluator emulates MySQL for a one-column UNION [ALL] SELECT (0x hex literals,
integers, a*b, CONCAT()); "/**/", "-- " and "#" comments are honoured.

SGALLERY_MODE:
  vuln      — the code above, MySQL 4.x+ (UNION supported).
  nounion   — the code above on MySQL 3.23: UNION is a syntax error (fetch warning only).
  patched   — idimage / idalbum cast with intval() (hardened install): no injection.
  sqlerror  — (TN) a page that prints a MySQL syntax error and the fetch warning for every
              request, whatever the id.
SGALLERY_DIR (default /modules/Sgallery) is where imageview.php is served.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SGALLERY_MODE", "patched")
SCRIPT = os.environ.get("SGALLERY_DIR", "/modules/Sgallery").rstrip("/") + "/imageview.php"

JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
IMAGES = {1: JPEG, 2: JPEG}
ALBUMS = {1: JPEG}

WARNING = ("<br />\n<b>Warning</b>:  mysql_fetch_row(): supplied argument is not a valid MySQL "
           "result resource in <b>/var/www/html/includes/sql_layer.php</b> on line <b>286</b><br />\n"
           "<br />\n<b>Warning</b>:  Cannot modify header information - headers already sent by "
           "(output started at /var/www/html/includes/sql_layer.php:286) in "
           "<b>/var/www/html/modules/Sgallery/imageview.php</b> on line <b>20</b><br />\n")
SYNTAX = ("You have an error in your SQL syntax.  Check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '\\'' at line 1\n")


class SqlError(Exception):
    pass


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [x.strip() for x in out]


def ev(e):
    e = e.strip()
    m = re.fullmatch(r"(?i)concat\((.*)\)", e, re.S)
    if m:
        return "".join(ev(x) for x in split_top(m.group(1)))
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError("syntax")


def run_query(table, tail):
    """select picture from <table> where id=<tail> — returns the first row's picture or None."""
    sql = tail.replace("/**/", " ")
    sql = re.split(r"--\s|#", sql, maxsplit=1)[0]
    if "/*" in sql or "'" in sql or '"' in sql:
        raise SqlError("syntax")
    m = re.fullmatch(r"\s*(-?\d+)\s*", sql)
    if m:
        row = table.get(int(m.group(1)))
        return row
    m = re.fullmatch(r"(?is)\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.+?)\s*", sql)
    if m and MODE != "nounion":
        if len(split_top(m.group(2))) != 1:
            raise SqlError("column count")
        row = table.get(int(m.group(1)))
        if row is not None:
            return row
        return ev(m.group(2)).encode("latin1")
    raise SqlError("syntax")


def php_int(v):
    m = re.match(r"\s*[+-]?\d+", v)
    return int(m.group(0)) if m else 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>\n")
            return
        params = {}
        for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True):
            params.setdefault(k, v)
        idalbum, idimage = params.get("idalbum", ""), params.get("idimage", "")
        if MODE == "sqlerror":
            self._send(200, SYNTAX + WARNING)
            return
        if idalbum not in ("", "0"):
            table, val = ALBUMS, idalbum
        elif idimage not in ("", "0"):
            table, val = IMAGES, idimage
        else:
            self._send(200, WARNING)       # $result unset → fetch warning
            return
        try:
            if MODE == "patched":
                pic = table.get(php_int(val))
            else:
                pic = run_query(table, val)
        except SqlError:
            self._send(200, WARNING)
            return
        self._send(200, pic or b"", "image/jpeg")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
