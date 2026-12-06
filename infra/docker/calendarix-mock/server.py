#!/usr/bin/env python3
"""Calendarix mock — CVE-2005-1865 (cal_week.php catview SQL injection).

Emulates cal_week.php?op=week&catview=<catview>, which appends `catview`
unquoted to the per-day events query (run once per day of the week, 7 times)
    ... and approved='1' and calendar_events.cat=<catview> order by starttime,title ASC
and hands each result to mysql_num_rows() / mysql_fetch_object(): a failed
query prints the PHP 5 warning "mysql_num_rows(): supplied argument is not a
valid MySQL result resource". Behaviour reproduced from a reconstructed PHP
sink on MariaDB 10.11 (empty events table):
  - `999 and 1=IF(a+b=s,1,(SELECT 1 UNION SELECT 2))` fails ("Subquery returns
    more than 1 row") whenever a+b != s;
  - a stray quote is a syntax error; a plain number is valid.

CALENDARIX_MODE:
  vuln       Calendarix Advanced 1.5 / 0.6 before 20050830, errors displayed.
  vuln_php8  same code on PHP 8 with a mysql_* -> mysqli shim: the first failed
             fetch is a fatal TypeError naming mysqli_num_rows().
  vuln_nounion  errors displayed, but a filter answers any request containing
             UNION with a blank page — the boolean proof cannot run, the
             quote + control branch (QoD 75) carries the detection.
  alwayswarn not vulnerable: a broken install that prints the warning on every
             request, the control included — must stay clean.
  patched    Calendarix 0.6.20050830: catview reset to 0 when it holds any of
             - ' * < > ; + @ or the words "and" / "or" (cal_header.inc.php).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CALENDARIX_MODE", "patched")
PAGES = {"/cal_week.php", "/calendarix/cal_week.php"}

BOOL_RE = re.compile(r"^(\d+) and 1=IF\((\d+)\+(\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\)$", re.I)

HEAD = ("<html><head><title>Calendarix</title>"
        "<link rel=stylesheet href='cal.css' type='text/css'></head><body>\n"
        "<table class=headerfont width=100%><tr><td>Week 49</td></tr></table>\n")
FOOT = ("<a href='http://www.calendarix.com' target=_BLANK>"
        "<img src=\"images/calendarix.gif\" Alt=\"About Calendarix 0.6.20050215\" "
        "border=0 width=88 height=31 /></a></body></html>\n")
WARN = ("<br />\n<b>Warning</b>:  mysql_{fn}(): supplied argument is not a valid MySQL "
        "result resource in <b>/var/www/html/calendarix/cal_week.php</b> on line <b>{line}</b><br />\n")
FATAL = ("<br />\n<b>Fatal error</b>:  Uncaught TypeError: mysqli_num_rows(): Argument #1 ($result) "
         "must be of type mysqli_result, bool given in /var/www/html/calendarix/cal_week.php:186\n"
         "Stack trace:\n#0 {main}\n  thrown in <b>/var/www/html/calendarix/cal_week.php</b> "
         "on line <b>186</b><br />\n")


def query_fails(catview):
    """True when `... cat=<catview> order by ...` is broken SQL on MariaDB."""
    if re.fullmatch(r"\d+", catview):
        return False
    m = BOOL_RE.match(catview)
    if m:
        return int(m.group(2)) + int(m.group(3)) != int(m.group(4))
    return True  # quote, stray text: syntax error


def filtered(catview):
    """Calendarix 0.6.20050830 cal_header.inc.php filter."""
    if re.search(r"[\-'*<>;+@]", catview) or "and" in catview or "or" in catview:
        return "0"
    return catview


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
        if url.path not in PAGES:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        qs = parse_qs(url.query, keep_blank_values=True)
        catview = qs.get("catview", ["0"])[0]
        if MODE == "patched":
            catview = filtered(catview)
        if MODE == "vuln_nounion" and "union" in catview.lower():
            self._send(200, HEAD + FOOT)
            return
        fails = MODE == "alwayswarn" or (catview not in ("", "0") and query_fails(catview))
        out = [HEAD]
        for _day in range(7):
            if not fails:
                out.append("<br/>\n")
                continue
            if MODE == "vuln_php8":
                out.append(FATAL)
                self._send(200, "".join(out))
                return
            out.append(WARN.format(fn="num_rows", line=186))
            out.append(WARN.format(fn="fetch_object", line=188))
        out.append(FOOT)
        self._send(200, "".join(out))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
