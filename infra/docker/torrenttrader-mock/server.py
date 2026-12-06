#!/usr/bin/env python3
"""TorrentTrader Classic 1.08 / 1.09 mock — browse.php 'wherecatin' SQL injection (CVE-2009-2157).

TorrentTrader Classic imports every request variable as a global
(import_request_variables('GPC') in backend/functions.php) and browse.php only
assigns $wherecatin when several categories are ticked, so ?wherecatin=<x>
lands unquoted in

  SELECT COUNT(*) FROM torrents WHERE visible = 'yes' AND category IN(<x>)

and a failing query is printed with die(mysql_error()). The SQL engine is
emulated for the shapes the feed sends:
  * 0) AND extractvalue(1,concat(0x7e,<a>*<b>)) AND (1
        → "XPATH syntax error: '~<a×b>'" (MySQL 5.1+ / MariaDB)
  * a bare identifier → "Unknown column '<x>' in 'where clause'"
  * a list of numbers → the browse page
  * anything else     → a generic MySQL syntax error

Modes (TT_MODE):
  vuln      1.08 / original 1.09 on MySQL 5.1+.
  mysql50   same, but the database has no EXTRACTVALUE (MySQL 5.0).
  patched   1.09 re-upload: $wherecatin = "" before use, the parameter is ignored.
  reflect   honeypot: browse page that echoes the raw (decoded) query string
            after a fake "XPATH syntax error: '~'" text, evaluating nothing.
TT_DIR (default "") is the directory browse.php lives in, e.g. "/upload".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("TT_MODE", "patched")
BASE = os.environ.get("TT_DIR", "").rstrip("/")

PAGE = """<html><head><title>TorrentTrader :: Browse Torrents</title>
<link rel="stylesheet" type="text/css" href="themes/default/theme.css" /></head>
<body>
<form method="get" action="browse.php">
<table align="center" class=bottom><tr>
<td style="padding-bottom: 2px;padding-left: 2px"><a class=catlink href=browse.php?cat=1>Movies</a><input name=c1 type="checkbox" value=1></td>
<td style="padding-bottom: 2px;padding-left: 2px"><a class=catlink href=browse.php?cat=2>Music</a><input name=c2 type="checkbox" value=1></td>
<td class=bottom style="padding-left: 5px"><div align=left>(<a href=browse.php?all=1><b>Show all</b></a>)</div></td>
</tr><tr><td class=bottom><div align=center><input type="submit" class=btn value="Go!"/></div></td></tr></table>
</form>
{extra}<b>Nothing found!</b> No torrents were found based on your search criteria.
<BR><BR><BR><CENTER>Page Generated in 0.004120 seconds!<BR>Powered by TorrentTrader Classic v1.08<br><a href=http://www.torrenttrader.org target=_blank>www.torrenttrader.org</a></CENTER>
</BODY></HTML>
"""

XPATH = re.compile(r"^0\) AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\) AND \(1$", re.I)
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
NUMS = re.compile(r"^\d+(,\d+)*$")
SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")


def run_count(wherecatin):
    """Return None when the COUNT(*) query succeeds, else the mysql_error() text."""
    m = XPATH.match(wherecatin)
    if m:
        if MODE == "mysql50":
            return "FUNCTION tt.extractvalue does not exist"
        return "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2)))
    if NUMS.match(wherecatin):
        return None
    if IDENT.match(wherecatin):
        return "Unknown column '%s' in 'where clause'" % wherecatin
    return SYNTAX % ((wherecatin + ")")[:80])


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
        url = urlsplit(self.path)
        if url.path != BASE + "/browse.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(url.query, keep_blank_values=True))
        wherecatin = q.get("wherecatin", "")
        if MODE in ("vuln", "mysql50") and wherecatin:
            err = run_count(wherecatin)
            if err is not None:
                self._send(200, err)  # die(mysql_error())
                return
        extra = ""
        if MODE == "reflect" and url.query:
            raw = unquote(url.query)
            extra = "<p>XPATH syntax error: '~' in your filter: %s</p>\n" % raw
        self._send(200, PAGE.format(extra=extra))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
