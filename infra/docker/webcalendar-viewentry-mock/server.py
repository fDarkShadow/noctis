#!/usr/bin/env python3
"""WebCalendar 0.9.x mock — view_entry.php 'id' SQL injection (Nov 2004).

view_entry.php (up to 1.0RC3) pastes $id unquoted into
    SELECT webcal_entry.cal_id FROM webcal_entry, webcal_entry_user WHERE
    webcal_entry.cal_id = webcal_entry_user.cal_id AND webcal_entry.cal_id = <id>
    AND (webcal_entry.cal_create_by = '__public__' OR
    webcal_entry_user.cal_login = '__public__')
A failed query ends in includes/php-dbi.php dbi_fatal_error():
    <h2>Error</h2>\\n<!--begin_error(dbierror)-->\\n<msg>\\n<!--end_error-->
with <msg> = "Error executing query: <mysql_error>\\n\\n<br />\\n<sql>" up to
0.9.44 (and in 1.0RC1–RC3), and only "Error executing query." in 0.9.45.

magic_quotes_gpc is on (PHP 4 default): ' arrives as \\'.

SQL shapes emulated:
  * a plain number                                → entry page ("Invalid entry id")
  * 1 AND extractvalue(1,concat(0x7e,<a>*<b>))    → "XPATH syntax error: '~<a×b>'"
  * anything else                                 → MySQL syntax error

Modes (WEBCAL_MODE):
  vuln     0.9.44 on MySQL 5.1+ (verbose error page).
  silent   0.9.45: error page without details.
  mysql4   0.9.44 on MySQL 4.x / 5.0: no EXTRACTVALUE, syntax error instead.
  patched  1.0.0: non-numeric id → "Invalid entry id." (no query).
  reflect  honeypot: echoes the raw id in fake XPath error text, evaluates nothing.
WEBCAL_DIR (default "") is the install directory, e.g. "/webcalendar".
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("WEBCAL_MODE", "patched")
BASE = os.environ.get("WEBCAL_DIR", "").rstrip("/")

HEADER = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"
"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
<head><title>WebCalendar</title></head>
<body id="viewentry">
"""
TRAILER = """<div id="trailer">Go to: <a href="month.php">This month</a></div>
<a class="aboutinfo" href="http://www.k5n.us/webcalendar.php">WebCalendar v0.9.44 (02 Aug 2004)</a>
</body></html>
"""
SQL = ("SELECT webcal_entry.cal_id FROM webcal_entry, webcal_entry_user WHERE "
       "webcal_entry.cal_id = webcal_entry_user.cal_id AND webcal_entry.cal_id = %s "
       "AND (webcal_entry.cal_create_by = '__public__' OR webcal_entry_user.cal_login = '__public__')")
SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)


class SqlError(Exception):
    pass


def run_query(id_):
    if id_.isdigit():
        return None
    m = XPATH.match(id_)
    if m and MODE != "mysql4":
        raise SqlError("XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
    rest = re.sub(r"^\d+\s*", "", id_)
    raise SqlError(SYNTAX % (rest + " AND (webcal_entry.cal_create_by = '__public__' OR web")[:80])


def dbi_fatal_error(msg):
    return "<h2>Error</h2>\n<!--begin_error(dbierror)-->\n%s\n<!--end_error-->\n" % msg


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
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
        if page in ("/", "/index.php", "/month.php"):
            return self._send(200, HEADER + "<h2>December 2004</h2>\n" + TRAILER)
        if page != "/view_entry.php":
            return self._send(404, "Not found", "text/plain")
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        raw = params.get("id", "")
        if MODE == "patched" and (not raw.isdigit() or int(raw) <= 0):
            return self._send(200, HEADER + "<h2>Error</h2>\nInvalid entry id.\n" + TRAILER)
        if MODE == "reflect" and not raw.isdigit():
            return self._send(200, HEADER + "<h2>Error</h2>\n<p>XPATH syntax error: '~%s'</p>\n"
                              "<p>Invalid entry id: %s</p>\n" % (html.escape(raw), html.escape(raw)) + TRAILER)
        id_ = raw.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')  # magic_quotes_gpc
        try:
            run_query(id_)
        except SqlError as e:
            if MODE == "silent":
                msg = "Error executing query."
            else:
                msg = "Error executing query: %s\n\n<br />\n%s" % (e, SQL % id_)
            return self._send(200, dbi_fatal_error(msg))
        return self._send(200, HEADER + "<h2>Error</h2>\nInvalid entry id: %s\n" % html.escape(raw) + TRAILER)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
