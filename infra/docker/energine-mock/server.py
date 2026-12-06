#!/usr/bin/env python3
"""Energine <= 2.3.8 mock — CVE-2010-4185 (NRGNSID cookie SQL injection).

Energine lives under /energine/ (the web root answers a plain 404, so the feed
has to walk its base-path list). UserSession::__construct() runs, for a cookie
that matches no live session,
    DELETE FROM `share_session` WHERE session_native_id = '<NRGNSID>'
with the raw cookie; a failed query renders error_page.xslt with the title
ERR_DATABASE_ERROR (SQL text + MySQL error only in debug mode).
Behaviour reproduced from a reconstructed PHP/PDO sink on MariaDB 10.11:
  - RLIKE IF(a-b=s,1,0x28) fails ("(" regex) whenever a-b != s, even with no
    matching row; the right difference is valid SQL and deletes nothing.
Cookies are decoded like PHP 5 (urldecode: "+" becomes a space).

ENERGINE_MODE:
  vuln          errors shown as the ERR_DATABASE_ERROR title only (production).
  vuln_debug    site.debug=1: the error page also lists the SQL and MySQL error.
  vuln_norlike  a filter answers 403 to any request whose cookie holds RLIKE —
                the boolean proof cannot run, the quote + control branch
                (QoD 75) must carry the detection.
  broken        not vulnerable, database down: every page is the
                ERR_DATABASE_ERROR page — must stay clean.
  patched       2.6+: the DELETE condition is quoted, no error.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("ENERGINE_MODE", "patched")
BASES = {"/energine/", "/energine/index.php"}

RLIKE_RE = re.compile(r"^(\w*)' AND 1 RLIKE IF\((\d+)-(\d+)=(\d+),1,0x28\) AND 'x'='x$", re.I)

FOOTER = '<div id="footer">Powered by <a href="http://energine.org">Energine</a></div>'
PAGE = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" '
        '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n'
        '<html><head><title>Energine — Главная</title></head><body><div id="container">'
        '<div id="header"><h1>Energine</h1></div><div id="main"><div id="content">'
        '<h2>Главная страница</h2><p>Добро пожаловать.</p></div></div>' + FOOTER
        + '</div></body></html>\n')
ERR_HEAD = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" '
            '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n'
            '<html><head><title>Errors</title></head><body><div id="container">'
            '<div id="header"><h1>Energine</h1></div><div id="main"><div id="content">'
            '<h2 id="page_title" style="font-size: 2em; color: #F00;">ERR_DATABASE_ERROR</h2>\n')
ERR_TAIL = '</div></div>' + FOOTER + '</div></body></html>\n'


def esc(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("'", "&#039;").replace('"', "&quot;"))


def delete_error(sid):
    """MySQL error text when the raw DELETE fails, or None when it is valid."""
    if "'" not in sid.replace("''", ""):
        return None
    m = RLIKE_RE.match(sid)
    if m:
        a, b, s = int(m.group(2)), int(m.group(3)), int(m.group(4))
        return None if a - b == s else "Got error 'parentheses not balanced' from regexp"
    near = sid[sid.index("'"):]
    return ("You have an error in your SQL syntax; check the manual that corresponds to "
            f"your MySQL server version for the right syntax to use near '{near}'' at line 1")


def cookie(header, name):
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return unquote_plus(v)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path not in BASES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>\n")
            return
        raw = self.headers.get("Cookie", "")
        sid = cookie(raw, "NRGNSID")
        if MODE == "broken":
            self._send(200, ERR_HEAD + ERR_TAIL)
            return
        if MODE == "vuln_norlike" and "rlike" in unquote_plus(raw).lower():
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>\n")
            return
        if sid is not None and MODE in ("vuln", "vuln_debug", "vuln_norlike"):
            err = delete_error(sid)
            if err is not None:
                body = ERR_HEAD
                if MODE == "vuln_debug":
                    sql = f"DELETE FROM `share_session` WHERE session_native_id = '{sid}'"
                    body += ("<p><strong>File: </strong>/var/www/core/kernel/DBA.class.php<br/>"
                             "<strong>Line: </strong>277</p>\n"
                             f"<ol><li>{esc(sql)}</li><li>{esc(err)}</li></ol>\n")
                self._send(200, body + ERR_TAIL)
                return
        self._send(200, PAGE)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
