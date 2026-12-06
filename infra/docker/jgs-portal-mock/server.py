#!/usr/bin/env python3
"""JGS-Portal 3.0.2 (WoltLab Burning Board 2 add-on) mock — jgs_portal_statistik.php
'year' SQL injection (CVE-2005-1633).

jgs_portal_statistik.php pastes the raw `year` GET value into its statistics
query; the Burning Board database class dies with its "SQL-DATABASE ERROR" page
(failing query + mysql_error()) when the query fails. The add-on's source is no
longer published, so the context of the value is emulated both ways:

  numeric  SELECT starttime FROM bb1_threads WHERE FROM_UNIXTIME(starttime,'%Y')=<year> AND FROM_UNIXTIME(starttime,'%c')=<month>
  quoted   SELECT starttime FROM bb1_threads WHERE FROM_UNIXTIME(starttime,'%Y')='<year>' AND FROM_UNIXTIME(starttime,'%c')='<month>'

SQL shapes emulated:
  * a plain number                                        → statistics table
  * 1 AND extractvalue(1,concat(0x7e,<a>*<b>))            → numeric context:
      "XPATH syntax error: '~<a×b>'" (MySQL 5.1+)
  * 1' AND extractvalue(1,concat(0x7e,<a>*<b>)) AND '1'='1 → quoted context: same
  * an unbalanced quote → "You have an error in your SQL syntax ... near '<rest>'"
Anything else that is not a number is a syntax error in numeric context, and
an empty table (string compare) in quoted context.

Modes (JGS_MODE):
  vuln      numeric context, MySQL 5.1+.
  quoted    quoted context, MySQL 5.1+.
  mysql50   numeric context, no EXTRACTVALUE (MySQL 5.0): only the quote
            syntax error shows.
  hidden    numeric context, MySQL 5.1+, board with $db->show_error = 0: the
            error details are in an HTML comment.
  patched   year/month cast to integers: never an SQL error.
  reflect   honeypot: echoes the raw year and prints fake XPath / syntax error
            text quoting it, without evaluating anything.
JGS_DIR (default "") is the board directory, e.g. "/wbb2".
"""
import html
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("JGS_MODE", "patched")
BASE = os.environ.get("JGS_DIR", "").rstrip("/")

HEADER = """<html>
<head><title>Mein Forum - Portal - Statistik</title>
<link rel="stylesheet" href="jgs_portal_style.css" type="text/css"></head>
<body>
<table width="100%" cellpadding="4"><tr><td class="tablea"><b>{heading}</b></td></tr>
"""
FOOTER = """</table>
<p align="center"><font size="1">JGS-Portal 3.0.2 &copy; JGS-XA &middot; Powered by Burning Board 2.3.6 &copy; WoltLab GmbH</font></p>
</body></html>
"""

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH_NUM = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)
XPATH_QUOTED = re.compile(r"^\d+' AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\) AND '1'='1$", re.I)

STATS = {1: 12, 2: 9, 3: 15}


class SqlError(Exception):
    def __init__(self, msg, errno=1064):
        super().__init__(msg)
        self.errno = errno


def build_query(year, month):
    if MODE == "quoted":
        return ("SELECT starttime FROM bb1_threads WHERE FROM_UNIXTIME(starttime,'%%Y')='%s' "
                "AND FROM_UNIXTIME(starttime,'%%c')='%s'" % (year, month))
    return ("SELECT starttime FROM bb1_threads WHERE FROM_UNIXTIME(starttime,'%%Y')=%s "
            "AND FROM_UNIXTIME(starttime,'%%c')=%s" % (year, month))


def xpath_or_missing(a, b):
    if MODE == "mysql50":
        raise SqlError("FUNCTION wbb.extractvalue does not exist", 1305)
    raise SqlError("XPATH syntax error: '~%d'" % (int(a) * int(b)), 1105)


def run_query(year, month):
    """Return the thread count, or raise SqlError like MySQL would."""
    if MODE == "quoted":
        tail = "' AND FROM_UNIXTIME(starttime,'%%c')='%s'" % month
        m = XPATH_QUOTED.match(year)
        if m:
            xpath_or_missing(*m.groups())
        if year.count("'") % 2 == 1:
            rest = year.split("'", 1)[1]
            raise SqlError(SYNTAX % (rest + tail)[:80])
        if "'" in year:
            raise SqlError(SYNTAX % year.split("'", 1)[1][:80])
        return STATS.get(int(month), 0) if year.isdigit() else 0
    tail = " AND FROM_UNIXTIME(starttime,'%%c')=%s" % month
    m = XPATH_NUM.match(year)
    if m:
        xpath_or_missing(*m.groups())
    if year.isdigit():
        return STATS.get(int(month), 0)
    if "'" in year:
        raise SqlError(SYNTAX % (year[year.index("'"):] + tail)[:80])
    raise SqlError(SYNTAX % (re.sub(r"^\d+", "", year).strip() + tail)[:80])


def db_error_page(query, err, uri, hidden):
    """WoltLab Burning Board 2 db::error() output."""
    msg = "<b>Database error in WoltLab Burning Board (2.3.6):</b> Invalid SQL: %s\n<br>" % query
    msg += "<b>mysql error:</b> %s\n<br>" % err
    msg += "<b>mysql error number:</b> %d\n<br>" % err.errno
    msg += "<b>Date:</b> %s\n<br>" % time.strftime("%d.%m.%Y @ %H:%M")
    msg += "<b>Script:</b> %s\n<br>" % uri
    msg += "<b>Referer:</b> \n<br><br>"
    if hidden:
        msg = "\n<!-- %s -->\n" % msg
    return ("</table><font face=\"Verdana\" size=2><b>SQL-DATABASE ERROR</b><br><br>%s</font>" % msg)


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if page in ("/", "/index.php", "/jgs_portal.php"):
            return self._send(200, HEADER.format(heading="Portal") +
                              "<tr><td><a href=\"jgs_portal_statistik.php?meinaction=themen&amp;month=1&amp;year=2005\">Statistik</a></td></tr>\n" + FOOTER)
        if page != "/jgs_portal_statistik.php":
            return self._send(404, "Not found", "text/plain")
        year = params.get("year", "2005")
        month = params.get("month", "1")
        action = params.get("meinaction", "themen")
        if MODE == "patched":
            y = re.match(r"\d+", year)
            mo = re.match(r"\d+", month)
            year = y.group(0) if y else "0"
            count = STATS.get(int(mo.group(0)) if mo else 0, 0)
        elif MODE == "reflect" and not year.isdigit():
            esc = html.escape(year)
            return self._send(200, HEADER.format(heading="Statistik %s" % esc) +
                              "<tr><td>Jahr %s</td></tr>\n<tr><td>XPATH syntax error: '~%s'</td></tr>\n"
                              "<tr><td>SQL-DATABASE ERROR: %s</td></tr>\n" % (esc, esc, SYNTAX % esc) + FOOTER)
        elif MODE == "reflect":
            count = STATS.get(int(month), 0) if month.isdigit() else 0
        else:
            if not month.isdigit():
                month = "1"
            try:
                count = run_query(year, month)
            except SqlError as e:
                return self._send(200, HEADER.format(heading="Statistik") +
                                  db_error_page(build_query(year, month), e, self.path, MODE == "hidden"))
        return self._send(200, HEADER.format(heading="Statistik: %s" % html.escape(action)) +
                          "<tr><td>Neue Themen %s/%s: %d</td></tr>\n" % (html.escape(month), html.escape(year), count) + FOOTER)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
