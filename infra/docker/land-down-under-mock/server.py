#!/usr/bin/env python3
"""Land Down Under (LDU) mock — ldu_log() request-URI SQL injection (CVE-2005-2675).

LDU 800 logs an unknown `m` value on index.php through ldu_log(), which puts the
raw REQUEST_URI into an INSERT without escaping it; a quote in the URL breaks the
query and LDU dies printing the MySQL error. This mock reproduces what MariaDB
10.11 answers for that INSERT (checked against a real reconstructed sink).

LDU_MODE:
  vuln        LDU 800 + MySQL >= 5.1: syntax error quoting the text after the
              quote; the extractvalue() payload yields "XPATH syntax error: '~<A*B>'"
  mysql50     LDU 800 on MySQL 5.0 (no EXTRACTVALUE): syntax error only
  patched     LDU 801: the logged text is escaped, the page renders normally
  alwayserror every page (the control too) prints a MySQL syntax error — must stay clean
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LDU_MODE", "patched")
KNOWN_M = {"", "home", "news"}
ERR_PREFIX = "<br />Fatal error : MySQL error : "
SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to "
          "your MySQL server version for the right syntax to use near '%s' at line 1")
EV_RE = re.compile(r"^'\+extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)\+'$")

PAGE = ("<html><head><title>LDU Site</title>"
        '<meta name="generator" content="Land Down Under Copyright Neocrome" />'
        '<meta name="keywords" content="LDU,land,down,under" /></head>'
        '<body><p>Welcome</p><p>Powered by <a href="http://www.neocrome.net">LDU 800</a></p>'
        "</body></html>")


def raw_m(raw_query):
    """The m value exactly as it sits in REQUEST_URI (never URL-decoded)."""
    for part in raw_query.split("&"):
        if part.startswith("m="):
            return part[2:]
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "LDUC=; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if path not in ("/index.php", "/ldu/index.php"):
            self._send(404, "Not found", "text/plain")
            return
        m_raw = raw_m(parts.query)
        m_val = parse_qs(parts.query).get("m", [""])[0]
        if MODE == "alwayserror":
            # echoes the raw query, marker included, on every request
            self._send(200, ERR_PREFIX + SYNTAX % (parts.query + "')")[:80])
            return
        if m_val not in KNOWN_M and MODE in ("vuln", "mysql50") and "'" in self.path:
            # INSERT ... VALUES (..., 'Wrong value for m - <REQUEST_URI>')
            ev = EV_RE.match(m_raw)
            if ev and MODE == "vuln":
                prod = int(ev.group(1)) * int(ev.group(2))
                self._send(200, ERR_PREFIX + "XPATH syntax error: '~%d'" % prod)
                return
            if ev:  # MySQL 5.0: no EXTRACTVALUE
                self._send(200, ERR_PREFIX + "FUNCTION ldu.extractvalue does not exist")
                return
            after = self.path.split("'", 1)[1]
            self._send(200, ERR_PREFIX + SYNTAX % (after + "')")[:80])
            return
        self._send(200, PAGE)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
