#!/usr/bin/env python3
"""ibProArcade (Invision Power Board 1.3 arcade module) mock — index.php
?act=Arcade&do=stats 'gameid' SQL injection (CVE-2004-1430).

show_stats() pastes gameid unquoted into
    SELECT COUNT(s_id) AS amount FROM ibf_games_scores WHERE gid=<gameid>
after IPB's clean_value() has rewritten & ' " ! $ < > into HTML entities. A
failed query ends in IPB's MySQL driver fatal_error() page: a textarea holding
htmlspecialchars("mySQL query error: <query>\n\nmySQL error: <error>...").

SQL shapes emulated (on the cleaned value):
  * a plain number                                → statistics page
  * 1 AND extractvalue(1,concat(0x7e,<a>*<b>))    → "XPATH syntax error: '~<a×b>'"
                                                    (MySQL 5.1+)
  * anything else                                 → "You have an error in your
                                                    SQL syntax ..." (the "#" of
                                                    &#39; starts a comment)

Modes (IBPA_MODE):
  vuln     MySQL 5.1+.
  mysql4   no EXTRACTVALUE (MySQL 4.x / 5.0): the extractvalue probe and the
           quote both end in a syntax error page.
  patched  Bugtraq fix: a non-numeric gameid answers "I don't think so annie."
  reflect  honeypot: echoes the raw gameid in fake XPath / SQL error text,
           without evaluating anything.
IBPA_DIR (default "") is the board directory, e.g. "/forums".
"""
import html
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("IBPA_MODE", "patched")
BASE = os.environ.get("IBPA_DIR", "").rstrip("/")

HEADER = """<html><head><title>My Board -&gt; Arcade</title>
<link rel="stylesheet" href="style_images/1/style.css"></head><body>
<div id="ipbwrapper"><div class="maintitle">{heading}</div>
"""
FOOTER = """<div class="copyright">ibProArcade v2.5.2 &copy; 2004 MrZeropage<br>
Powered by Invision Power Board(U) v1.3.1 Final &copy; 2003 &nbsp;IPS, Inc.</div>
</div></body></html>
"""

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)
QUERY = "SELECT COUNT(s_id) AS amount FROM ibf_games_scores WHERE gid=%s"


def clean_value(val):
    """IPB 1.3.1 functions.php clean_value() (the parts that matter here)."""
    val = val.replace("&", "&amp;")
    val = val.replace("<!--", "&#60;&#33;--").replace("-->", "--&#62;")
    val = re.sub(r"(?i)<script", "&#60;script", val)
    val = val.replace(">", "&gt;").replace("<", "&lt;").replace('"', "&quot;")
    val = val.replace("\n", "<br>").replace("$", "&#036;").replace("\r", "")
    val = val.replace("!", "&#33;").replace("'", "&#39;")
    return val


class SqlError(Exception):
    def __init__(self, msg, errno=1064):
        super().__init__(msg)
        self.errno = errno


def run_query(gid):
    if gid.isdigit():
        return {"1": 42, "2": 17}.get(gid, 0)
    m = XPATH.match(gid)
    if m and MODE != "mysql4":
        raise SqlError("XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))), 1105)
    rest = re.sub(r"^\d+\s*", "", gid)
    raise SqlError(SYNTAX % rest.split("#", 1)[0][:80])


def db_error_page(query, err):
    """IPB 1.3.1 sources/Drivers/mySQL.php fatal_error()."""
    the_error = "mySQL query error: %s" % query
    the_error += "\n\nmySQL error: %s\n" % err
    the_error += "mySQL error code: %d\n" % err.errno
    the_error += "Date: %s" % time.strftime("%A %dth of %B %Y %I:%M:%S %p")
    return ("<html><head><title>Invision Power Board Database Error</title>\n"
            "<style>P,BODY{ font-family:arial,sans-serif; font-size:11px; }</style></head><body>\n"
            "&nbsp;<br><br><blockquote><b>There appears to be an error with the My Board database.</b><br>\n"
            "You can try to refresh the page by clicking <a href=\"javascript:window.location=window.location;\">here</a>\n"
            "<br><br><b>Error Returned</b><br>\n"
            "<form name='mysql'><textarea rows=\"15\" cols=\"60\">%s</textarea></form>"
            "<br>We apologise for any inconvenience</blockquote></body></html>" % html.escape(the_error, quote=False))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=ISO-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if not path.startswith(BASE + "/"):
            return self._send(404, "Not found", "text/plain")
        page = path[len(BASE):]
        if page not in ("/", "/index.php"):
            return self._send(404, "Not found", "text/plain")
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if params.get("act") != "Arcade" or params.get("do") != "stats":
            return self._send(200, HEADER.format(heading="Board Index") +
                              "<a href=\"index.php?act=Arcade\">Arcade</a>\n" + FOOTER)
        raw = params.get("gameid", "")
        if MODE == "patched" and not raw.isdigit():
            return self._send(200, HEADER.format(heading="Board Message") +
                              "<div class=\"tablepad\">I don't think so annie.</div>\n" + FOOTER)
        if MODE == "reflect" and not raw.isdigit():
            esc = html.escape(raw)
            return self._send(200, HEADER.format(heading="Arcade stats for %s" % esc) +
                              "<div>XPATH syntax error: '~%s'</div>\n<div>mySQL query error: %s</div>\n"
                              "<div>mySQL error: %s</div>\n" % (esc, esc, SYNTAX % esc) + FOOTER)
        gid = clean_value(raw)
        try:
            amount = run_query(gid) if MODE != "reflect" else 0
        except SqlError as e:
            return self._send(200, db_error_page(QUERY % gid, e))
        return self._send(200, HEADER.format(heading="Arcade Statistics") +
                          "<div class=\"tablepad\">Game #%s: %d scores submitted</div>\n" % (html.escape(raw), amount) + FOOTER)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
