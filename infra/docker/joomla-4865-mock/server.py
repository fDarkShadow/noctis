#!/usr/bin/env python3
"""Joomla! mock with seven components that paste a request value into an SQL query
(CVE-2010-4865 and siblings: restaurantguide, ezautos, amblog, jeguestbook, clantools,
sgicatalog, aardvertiser).

Each component reads one request parameter RAW; numeric ones put it after `=`, quoted ones
inside '...'. A failed query is printed (Joomla 1.5 die($db->stderr())) or, when the database
layer is silent, a foreach() over the failed result prints a PHP warning.
The SQL engine is emulated only for the shapes the feed sends.

Modes (J4865_MODE):
  vuln     raw database errors printed (MySQL 5.1+, EXTRACTVALUE available).
  mysql50  no EXTRACTVALUE: only the quote syntax error shows.
  silent   database errors hidden: a failed query only yields the foreach() warning.
  patched  every value cast to an integer / escaped: never an SQL error.
  reflect  honeypot: echoes the raw value in fake errors without evaluating anything.
J4865_ONLY (comma list of option names) limits which components are vulnerable.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("J4865_MODE", "patched")
ONLY = [x for x in os.environ.get("J4865_ONLY", "").split(",") if x]

# option -> (param, quoted context?)
COMPONENTS = {
    "com_restaurantguide": ("id", False),
    "com_ezautos": ("firstCode", True),
    "com_amblog": ("articleid", False),
    "com_jeguestbook": ("d_itemid", False),
    "com_clantools": ("squad", True),
    "com_sgicatalog": ("id", False),
    "com_aardvertiser": ("cat_name", True),
}

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XP = r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)"
NUM_XPATH = re.compile(r"^\d+ AND " + XP + "$", re.I)
QUOTED_XPATH = re.compile(r"^\d+' AND " + XP + r" AND '1'='1$", re.I)

PAGE = """<!DOCTYPE html>
<html><head><meta name="generator" content="Joomla! 1.5 - Open Source Content Management" />
<title>Home</title></head>
<body><div id="content">%s</div></body></html>
"""


class SqlError(Exception):
    def __init__(self, num, msg):
        super().__init__(msg)
        self.num, self.msg = num, msg


def run_query(raw, quoted):
    if quoted:
        m = QUOTED_XPATH.match(raw)
        if m:
            if MODE == "mysql50":
                raise SqlError(1305, "FUNCTION joomla.extractvalue does not exist")
            raise SqlError(1105, "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
        if raw.count("'") % 2 == 1:
            i = raw.find("'")
            raise SqlError(1064, SYNTAX % (raw[i:] + "' LIMIT 1"))
        return None
    if re.fullmatch(r"\s*\d+\s*", raw):
        return None
    m = NUM_XPATH.match(raw)
    if m:
        if MODE == "mysql50":
            raise SqlError(1305, "FUNCTION joomla.extractvalue does not exist")
        raise SqlError(1105, "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
    i = raw.find("'")
    near = raw[i:] if i >= 0 else re.sub(r"^\s*\d+\s*", "", raw)
    raise SqlError(1064, SYNTAX % (near + " LIMIT 1"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path not in ("/", "/index.php"):
            return self._send(404, PAGE % "<h1>404 - Page not found</h1>")
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        opt = q.get("option")
        if opt not in COMPONENTS:
            return self._send(200, PAGE % "<p>Welcome to our site.</p>")
        param, quoted = COMPONENTS[opt]
        raw = q.get(param, "")
        if MODE == "reflect":
            return self._send(200, PAGE % (
                "<p>XPATH syntax error: '~%s'</p><p>%s</p>" % (raw, SYNTAX % raw)))
        if MODE == "patched" or (ONLY and opt not in ONLY):
            return self._send(200, PAGE % "<p>No entries found</p>")
        try:
            run_query(raw, quoted)
        except SqlError as e:
            if MODE == "silent":
                return self._send(200, PAGE % (
                    "<br />\n<b>Warning</b>:  Invalid argument supplied for foreach() in "
                    "<b>/var/www/components/%s/view.html.php</b> on line <b>57</b><br />" % opt))
            return self._send(200, 'DB function failed with error number %d <br /><font color="red">%s SQL=SELECT * FROM jos_items WHERE %s</font>'
                              % (e.num, e.msg, raw))
        return self._send(200, PAGE % "<p>No entries found</p>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
