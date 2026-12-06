#!/usr/bin/env python3
"""Invision Power Board 1.3 Final mock — index.php?act=calendar 'm' SQL
injection (CVE-2004-1785).

sources/calendar.php keeps the month as typed when intval() of it is non-zero:
    $this->chosen_month = ( ! intval($ibforums->input['m']) ) ? now : $ibforums->input['m'];
then pastes it unquoted into
    SELECT bday_day from ibf_members WHERE bday_month=<m>
after IPB's clean_value() has rewritten & ' " ! $ < > into HTML entities. A
failed query ends in IPB's MySQL driver fatal_error() page: a textarea holding
htmlspecialchars("mySQL query error: <query>\n\nmySQL error: <error>...").

SQL shapes emulated (on the cleaned value):
  * a plain number                                → calendar page
  * 1 AND extractvalue(1,concat(0x7e,<a>*<b>))    → "XPATH syntax error: '~<a×b>'"
  * anything else                                 → "You have an error in your
                                                    SQL syntax ..."

Modes (IPB_MODE):
  vuln     IPB 1.3 Final on MySQL 5.1+.
  mysql4   no EXTRACTVALUE (MySQL 4.x / 5.0): every non-numeric month ends in
           a syntax error page.
  zpp_strict  a PHP build (5.0.x) whose checkdate() rejects a non-numeric month: it prints
           "checkdate() expects parameter 1 to be long, string given in
           .../sources/calendar.php" and the month falls back to the current
           one (no query error).
  patched  IPB 1.3.1: both inputs go through intval(); the calendar is shown.
  reflect  honeypot: echoes the raw month in fake XPath / SQL error text,
           without evaluating anything.
IPB_DIR (default "") is the board directory, e.g. "/forums".
IPB_BDAY (default "1"): "0" turns the birthday calendar off, so the first
failing query is the multi-line ibf_calendar_events one (as in calendar.php).
"""
import html
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("IPB_MODE", "patched")
BASE = os.environ.get("IPB_DIR", "").rstrip("/")

HEADER = """<html><head><title>My Board -&gt; {heading}</title>
<link rel="stylesheet" href="style_images/1/style.css"></head><body>
<div id="ipbwrapper"><div class="maintitle">{heading}</div>
"""
FOOTER = """<div class="copyright">Powered by Invision Power Board(U) v1.3 Final &copy; 2003 &nbsp;IPS, Inc.</div>
</div></body></html>
"""
MONTHS = ["January", "February", "March", "April", "May", "June", "July",
          "August", "September", "October", "November", "December"]

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)
BDAY_QUERY = "SELECT bday_day from ibf_members WHERE bday_month=%s"
EVENTS_QUERY = ("SELECT * FROM ibf_calendar_events\n        \t\t\tWHERE event_repeat=1\n"
                "        \t\t\tAND ( repeat_unit IN ('w','m') OR (repeat_unit='y' AND month=%s) )\n"
                "        \t\t\t")
QUERY = BDAY_QUERY if os.environ.get("IPB_BDAY", "1") != "0" else EVENTS_QUERY
CHECKDATE = ("<br />\n<b>Warning</b>:  checkdate() expects parameter 1 to be long, string given in "
             "<b>/var/www/html/forums/sources/calendar.php</b> on line <b>86</b><br />\n")


def intval(val):
    m = re.match(r"\s*[+-]?\d+", val)
    return int(m.group(0)) if m else 0


def clean_value(val):
    """IPB 1.3 functions.php clean_value() (the parts that matter here)."""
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


def run_query(month):
    if month.isdigit():
        return
    m = XPATH.match(month)
    if m and MODE != "mysql4":
        raise SqlError("XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))), 1105)
    rest = re.sub(r"^\d+\s*", "", month)
    raise SqlError(SYNTAX % rest.split("#", 1)[0][:80])


def db_error_page(query, err):
    """IPB 1.3 sources/Drivers/mySQL.php fatal_error()."""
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


def calendar_page(month, year, prefix=""):
    return (prefix + HEADER.format(heading="Calendar") +
            "<div class=\"tablepad\">%s %d</div>\n<table class=\"tablebasic\"><tr><td>1</td><td>2</td></tr></table>\n"
            % (MONTHS[(month - 1) % 12], year) + FOOTER)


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
        if params.get("act") != "calendar":
            return self._send(200, HEADER.format(heading="Board Index") +
                              "<a href=\"index.php?act=calendar\">Calendar</a>\n" + FOOTER)
        now = time.localtime()
        raw_m = params.get("m", "")
        year = intval(params.get("y", "")) or now.tm_year
        if MODE == "reflect" and not raw_m.isdigit():
            esc = html.escape(raw_m)
            return self._send(200, HEADER.format(heading="Calendar for %s" % esc) +
                              "<div>XPATH syntax error: '~%s'</div>\n<div>mySQL query error: %s</div>\n"
                              "<div>mySQL error: %s</div>\n<div>Invalid date: %s</div>\n" % (esc, esc, SYNTAX % esc, esc)
                              + FOOTER)
        if not intval(raw_m):
            return self._send(200, calendar_page(now.tm_mon, year))
        if MODE == "patched" or raw_m.isdigit():
            month = intval(raw_m)
            if not 1 <= month <= 12:
                month = now.tm_mon
            return self._send(200, calendar_page(month, year))
        if MODE == "zpp_strict":
            return self._send(200, calendar_page(now.tm_mon, year, CHECKDATE))
        month = clean_value(raw_m)
        try:
            run_query(month)
        except SqlError as e:
            return self._send(200, db_error_page(QUERY % month, e))
        return self._send(200, calendar_page(intval(raw_m), year))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
