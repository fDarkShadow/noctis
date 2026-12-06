#!/usr/bin/env python3
"""Mock for CVE-2005-1548 — Advanced Guestbook 2.3.1 index.php entry SQL injection.

index.php (under ADVGB_DIR, default /guestbook) lists the entries with
    select x.*, ... order by x.id desc limit <entry>, 10
with entry unquoted. A failing query goes through mysql.class.php sql_error():
"Query Error" heading + "<pre>MySQL Error : Query Error / Error Number: <n>
<mysql_error()> ..." and nothing else. A normal page ends with the
"Powered by ... proxy2.de ... Advanced Guestbook 2.3.1" footer.

Modes (ADVGB_MODE):
  vuln         MySQL 5.x / MariaDB: "0,1 PROCEDURE ANALYSE(EXTRACTVALUE(1,
               CONCAT(0x7e,a*b)),1)" fails with "XPATH syntax error: '~<a*b>'";
               any other non-numeric entry gives the MySQL syntax error.
  vuln_mysql8  MySQL 8 (no PROCEDURE ANALYSE): every non-numeric entry gives
               the syntax error only.
  patched      2.4.x: entry goes through intval(), never an SQL error.
  reflect      (TN) entry echoed raw in the page, no SQL error at all.
ADVGB_MAGIC_QUOTES (default 1): magic_quotes_gpc adds a backslash before
quotes before the value reaches the query.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ADVGB_MODE", "patched")
BASE = os.environ.get("ADVGB_DIR", "/guestbook").rstrip("/")
MAGIC_QUOTES = os.environ.get("ADVGB_MAGIC_QUOTES", "1") == "1"
PER_PAGE = 10

HEAD = ("<html><head><title>Guestbook</title></head><body bgcolor=\"#FFFFFF\">"
        "<table width=\"95%\" border=\"0\" align=\"center\"><tr><td>"
        "<font face=\"Verdana\" size=\"2\"><b>Thank you for stopping by my site. "
        "Here you can leave your mark.</b></font></td></tr>")
ENTRIES = ("<tr><td>Alice<br>Sat May 07, 2005 10:12</td><td>Nice site!</td></tr>"
           "<tr><td><form method=\"post\" action=\"index.php\">"
           "<select name=\"entry\" class=\"select\"><option value=\"0\" selected>"
           "Select</option></select><input type=\"submit\" value=\"Go\" class=\"input\">"
           "</form></td></tr>")
FOOTER = ("<center><b><font face=\"Arial, Helvetica, sans-serif\" color=\"#CCCCCC\" size=\"1\">"
          "Powered by <a href=\"http://www.proxy2.de\" target=\"_blank\">"
          "<font color=\"#CCCCCC\" size=\"1\">Advanced Guestbook 2.3.1</font></a>"
          "</font></b></center>\n</body>\n</html>\n")

ANALYSE = re.compile(
    r"\s*\d+\s*,\s*\d+\s+procedure\s+analyse\s*\(\s*extractvalue\s*\(\s*1\s*,\s*"
    r"concat\s*\(\s*0x7e\s*,\s*(\d+)\s*\*\s*(\d+)\s*\)\s*\)\s*,\s*\d+\s*\)\s*(?:--\s.*|#.*)?",
    re.I | re.S)


def sql_error(number, description):
    err = (f"MySQL Error : Query Error\n"
           f"Error Number: {number} {description}\n"
           "Date        : Sat, May 7, 2005 10:12:00\n"
           "IP          : 127.0.0.1\n"
           "PHP Version : 4.3.11\n"
           "OS          : Linux\n")
    return "<b><font size=4 face=Arial>Query Error</font></b><hr><pre>" + err + "</pre>"


def syntax_error(entry):
    tail = f"{entry}, {PER_PAGE}"
    m = re.match(r"\s*\d+", tail)
    near = tail[m.end():] if m else tail
    return sql_error(1064, "You have an error in your SQL syntax; check the manual that "
                     "corresponds to your MySQL server version for the right syntax to use "
                     f"near '{near[:80]}' at line 1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def page(self, extra=""):
        return HEAD + extra + ENTRIES + "</table>" + FOOTER

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != BASE + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        qs = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        entry = qs.get("entry", ["0"])[0]
        if MAGIC_QUOTES:
            entry = re.sub(r"(['\"\\])", r"\\\1", entry)

        if MODE == "reflect":
            self._send(200, self.page(f"<tr><td>Showing from entry {entry}</td></tr>"))
            return
        if MODE not in ("vuln", "vuln_mysql8") or re.fullmatch(r"\s*\d+\s*", entry):
            # patched: intval($entry); numeric entry: normal page
            self._send(200, self.page())
            return
        m = ANALYSE.fullmatch(entry)
        if MODE == "vuln" and m:
            body = sql_error(1105, "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
        else:
            body = syntax_error(entry)
        self._send(200, body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
