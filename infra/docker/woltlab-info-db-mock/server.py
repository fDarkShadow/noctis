#!/usr/bin/env python3
"""Burning Board 2 Info-DB module mock — info_db.php 'fileid' SQL injection
(CVE-2005-3369, CVE-2006-1094).

info_db.php?action=file&fileid=<n> pastes the raw `fileid` into its file query;
the Burning Board database class prints its "Database error in WoltLab Burning
Board" page (failing query + mysql_error()) when the query fails. The module's
source is not published any more, so both contexts are emulated:

  numeric  SELECT * FROM bb1_db_files WHERE fileid=<fileid>
  quoted   SELECT * FROM bb1_db_files WHERE fileid='<fileid>'

SQL shapes emulated:
  * a plain number                                        -> the file page
  * 1 AND extractvalue(1,concat(0x7e,<a>*<b>))            -> numeric context:
      "XPATH syntax error: '~<a×b>'" (MySQL 5.1+)
  * 1' AND extractvalue(1,concat(0x7e,<a>*<b>)) AND '1'='1 -> quoted context
  * 1/**/UNION/**/SELECT/**/                              -> MySQL syntax error
  * anything else that is not a number                    -> syntax error
    (numeric) / empty result (quoted, when the quotes balance)

INFODB_MODE
  vuln      numeric context, MySQL 5.1+.
  quoted    quoted context, MySQL 5.1+.
  mysql50   numeric context, no EXTRACTVALUE (MySQL 5.0): only the UNION
            syntax error shows.
  hidden    numeric context, board with show_error=0: details in an HTML comment.
  patched   fileid cast to an integer: never an SQL error.
  reflect   honeypot: echoes the raw fileid and prints fake XPath / error text
            quoting it, without evaluating anything (also prints the error
            for the plain request's neighbours? no — plain numbers are clean).
INFODB_DIR (default "") is the board directory, e.g. "/wbb2".
"""
import html
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("INFODB_MODE", "patched")
BASE = os.environ.get("INFODB_DIR", "").rstrip("/")

HEADER = """<html>
<head><title>Mein Forum - Datenbank</title></head>
<body>
<table width="100%" cellpadding="4"><tr><td class="tablea"><b>{heading}</b></td></tr>
"""
FOOTER = """</table>
<p align="center"><font size="1">Info-DB 2.7 &middot; Powered by Burning Board 2.3.6 &copy; WoltLab GmbH</font></p>
</body></html>
"""

SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH_NUM = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)
XPATH_QUOTED = re.compile(r"^\d+' AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\) AND '1'='1$", re.I)


class SqlError(Exception):
    def __init__(self, msg, errno=1064):
        super().__init__(msg)
        self.errno = errno


def build_query(fileid):
    if MODE == "quoted":
        return "SELECT * FROM bb1_db_files WHERE fileid='%s'" % fileid
    return "SELECT * FROM bb1_db_files WHERE fileid=%s" % fileid


def xpath_or_missing(a, b):
    if MODE == "mysql50":
        raise SqlError("FUNCTION wbb.extractvalue does not exist", 1305)
    raise SqlError("XPATH syntax error: '~%d'" % (int(a) * int(b)), 1105)


def run_query(fileid):
    """Return True when the file exists, or raise SqlError like MySQL would."""
    if MODE == "quoted":
        m = XPATH_QUOTED.match(fileid)
        if m:
            xpath_or_missing(*m.groups())
        if fileid.count("'") % 2 == 1:
            raise SqlError(SYNTAX % fileid.split("'", 1)[1][:80])
        return fileid == "1"
    m = XPATH_NUM.match(fileid)
    if m:
        xpath_or_missing(*m.groups())
    if fileid.isdigit():
        return fileid == "1"
    raise SqlError(SYNTAX % re.sub(r"^\d+", "", fileid).replace("/**/", " ").strip()[:80])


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
    return "</table><font face=\"Verdana\" size=2><b>SQL-DATABASE ERROR</b><br><br>%s</font>" % msg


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
        if page != "/info_db.php":
            return self._send(404, "Not found", "text/plain")
        fileid = params.get("fileid", "1")
        if MODE == "patched":
            m = re.match(r"\d+", fileid)
            fileid = m.group(0) if m else "0"
        elif MODE == "reflect" and not fileid.isdigit():
            esc = html.escape(fileid)
            return self._send(200, HEADER.format(heading="Datei %s" % esc) +
                              "<tr><td>XPATH syntax error: '~%s'</td></tr>\n"
                              "<tr><td>You searched for %s: %s</td></tr>\n" % (esc, esc, SYNTAX % esc) + FOOTER)
        else:
            try:
                found = run_query(fileid)
            except SqlError as e:
                return self._send(200, HEADER.format(heading="Datenbank") +
                                  db_error_page(build_query(fileid), e, self.path, MODE == "hidden"))
            return self._send(200, HEADER.format(heading="Datei") +
                              ("<tr><td>Datei 1: test.zip</td></tr>\n" if found else "<tr><td>Datei nicht gefunden</td></tr>\n") + FOOTER)
        return self._send(200, HEADER.format(heading="Datei") +
                          ("<tr><td>Datei 1: test.zip</td></tr>\n" if fileid == "1" else "<tr><td>Datei nicht gefunden</td></tr>\n") + FOOTER)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
