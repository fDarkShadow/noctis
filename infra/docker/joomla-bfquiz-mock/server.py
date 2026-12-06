#!/usr/bin/env python3
"""Joomla! BF Quiz (com_bfquiztrial) mock — 'catid' SQL injection in the category view (CVE-2010-5032).

The component's category view builds its query from the RAW request catid:

  numeric context : SELECT ... FROM `jos_bfquiztrial_cat` WHERE id=<id> ...
  quoted context  : SELECT ... FROM `jos_bfquiztrial_cat` WHERE id='<id>' ...

and prints a failed query (Joomla 1.5/2.5 die($db->stderr())).

The SQL engine is emulated only for the shapes the feed sends.

Modes (BFQUIZ_MODE):
  vuln         numeric context, MySQL 5.1+, raw database error printed.
  vuln_quoted  quoted context (the catid sits inside '...').
  mysql50      numeric context, no EXTRACTVALUE (MySQL 5.0): only the quote
               syntax error shows.
  patched      catid cast to an integer: never an SQL error.
  reflect      honeypot: echoes the raw catid inside fake XPath / syntax errors
               without evaluating anything.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("BFQUIZ_MODE", "patched")
QUOTED = MODE == "vuln_quoted"

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
NUM_XPATH = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)
QUOTED_XPATH = re.compile(r"^\d+' AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\) AND '1'='1$", re.I)
CATS = {1: "General knowledge"}

PAGE = """<!DOCTYPE html>
<html><head><meta name="generator" content="Joomla! 1.5 - Open Source Content Management" />
<title>Home</title></head>
<body><div id="content">%s</div></body></html>
"""


class SqlError(Exception):
    def __init__(self, num, msg):
        super().__init__(msg)
        self.num, self.msg = num, msg


def run_query(raw):
    """Return the object name, None for no row, or raise SqlError."""
    if QUOTED:
        # WHERE id='<raw>'
        m = QUOTED_XPATH.match(raw)
        if m:
            raise SqlError(1105, "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
        if raw.count("'") % 2 == 1:
            i = raw.find("'")
            raise SqlError(1064, SYNTAX % (raw[i:] + "' LIMIT 1"))
        if re.fullmatch(r"\d+", raw):
            return CATS.get(int(raw))
        return None
    if re.fullmatch(r"\s*\d+\s*", raw):
        return CATS.get(int(raw))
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
        if q.get("option") != "com_bfquiztrial":
            return self._send(200, PAGE % "<p>Welcome to our site.</p>")
        if q.get("view") != "bfquiztrial":
            return self._send(200, PAGE % "<p>BF Quiz</p>")
        raw = q.get("catid", "")
        if MODE == "reflect":
            return self._send(200, PAGE % (
                "<p>XPATH syntax error: '~%s'</p><p>%s</p>" % (raw, SYNTAX % raw)))
        if MODE == "patched":
            m = re.match(r"\s*\d+", raw)
            raw = str(int(m.group(0))) if m else "0"
        try:
            name = run_query(raw)
        except SqlError as e:
            return self._send(200, 'DB function failed with error number %d <br /><font color="red">%s SQL=SELECT * FROM jos_bfquiztrial_cat WHERE id=%s</font>'
                              % (e.num, e.msg, raw))
        if name is None:
            return self._send(200, PAGE % "<p>Category not found</p>")
        return self._send(200, PAGE % ('<div class="bfquiz"><h3>%s</h3></div>' % name))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
