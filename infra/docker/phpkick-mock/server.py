#!/usr/bin/env python3
"""PHPKick 0.8 mock — statistics.php 'gameday' SQL injection (CVE-2010-3029).

PHPKick 0.8 pastes the raw `gameday` GET value of statistics.php
(action=overview) into its statistics query as a bare number and prints the
MySQL error when the query fails (public PoC EDB-14578 appends
"union select ..." to gameday without a quote):

  SELECT ... FROM kick_spiele WHERE spieltag=<gameday> ORDER BY id

The SQL engine is emulated for the shapes the feed sends:
  * a plain number                                    → statistics table
  * 1 AND extractvalue(1,concat(0x7e,<a>*<b>))        → "XPATH syntax error:
      '~<a×b>'" (MySQL 5.1+)
  * anything else that is not a number                → "You have an error in
      your SQL syntax ... near '<rest>' at line 1"

Modes (PK_MODE):
  vuln      MySQL 5.1+.
  mysql50   the database has no EXTRACTVALUE (MySQL 5.0): only the syntax
            error shows.
  patched   gameday cast to an integer: never an SQL error.
  reflect   honeypot: echoes the raw gameday and prints a fake XPath error and
            a fake "SQL syntax" error quoting it, without evaluating anything.
  canned    honeypot: any non-numeric gameday prints the same fixed MySQL
            syntax error (it never quotes the input).
PK_DIR (default "") is the install directory, e.g. "/phpkick".
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("PK_MODE", "patched")
BASE = os.environ.get("PK_DIR", "").rstrip("/")

STATS = {1: [("FC Nord", "2:1", "SV Sued"), ("TSV Ost", "0:0", "SC West")]}

HEADER = """<HTML>
<HEAD>
<TITLE>PHPKick</TITLE>
<link rel="stylesheet" href="style.css" type="text/css">
</HEAD>
<BODY>
<table width="100%"><tr><td><a href="index.php">Start</a> | <a href="statistics.php?action=overview">Statistik</a> | <a href="tipps.php">Tipps</a></td></tr></table>
"""
FOOTER = """<hr>
<div class="copy">&copy; 2004 PHPKick.de Version 0.8</div>
</BODY></HTML>
"""

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)


class SqlError(Exception):
    pass


def run_query(gameday):
    """Return the matches of gameday, or raise SqlError like MySQL would."""
    tail = " ORDER BY id"
    m = XPATH.match(gameday)
    if m:
        if MODE == "mysql50":
            raise SqlError("FUNCTION phpkick.extractvalue does not exist")
        raise SqlError("XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
    if gameday.isdigit():
        return STATS.get(int(gameday), [])
    if "'" in gameday:
        raise SqlError(SYNTAX % (gameday[gameday.index("'"):] + tail))
    raise SqlError(SYNTAX % (re.sub(r"^\d+", "", gameday).strip() + tail))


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

    def _page(self, content):
        self._send(200, HEADER + content + FOOTER)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if not path.startswith(BASE + "/"):
            return self._send(404, "Not found", "text/plain")
        page = path[len(BASE):]
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if page in ("/", "/index.php"):
            return self._page("<h2>Willkommen bei PHPKick</h2>\n"
                              "<p><a href=\"statistics.php?action=overview&gameday=1\">Spieltag 1</a></p>\n")
        if page != "/statistics.php":
            return self._send(404, "Not found", "text/plain")
        gameday = params.get("gameday", "1")
        if MODE == "patched":
            m = re.match(r"\d+", gameday)
            rows = STATS.get(int(m.group(0)) if m else 0, [])
        elif MODE == "reflect":
            esc = html.escape(gameday)
            return self._page("<p>Spieltag %s</p>\n<p>XPATH syntax error: '~%s'</p>\n<p>%s</p>\n"
                              % (esc, esc, SYNTAX % esc))
        elif MODE == "canned":
            if not gameday.isdigit():
                return self._send(200, HEADER + SYNTAX % "ORDER BY id")
            rows = STATS.get(int(gameday), [])
        else:
            try:
                rows = run_query(gameday)
            except SqlError as e:
                # mysql_query(...) or die(mysql_error())
                return self._send(200, HEADER + str(e))
        body = "".join("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % r for r in rows) \
            or "<tr><td colspan=3>Keine Spiele</td></tr>"
        return self._page("<table>%s</table>\n" % body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
