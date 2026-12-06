#!/usr/bin/env python3
"""PHPSurveyor 0.98 mock — CVE-2005-2398 (sid SQL injection in browse.php / export.php).

Emulates <dir>/browse.php?sid=<sid> and <dir>/admin/export.php?sid=<sid> of
PHPSurveyor 0.98: the script appends `sid` unquoted to
    SELECT * FROM phpsurveyor_answers WHERE sid=<sid>
and hands the result to mysql_num_rows()/mysql_fetch_array(): a failed query
prints the PHP 4/5 warning "mysql_num_rows(): supplied argument is not a valid
MySQL result resource in .../browse.php". SQL behaviour (MariaDB / MySQL 4.1+):
  - `0 and 1=IF(a+b=s,1,(SELECT 1 UNION SELECT 2))` fails ("Subquery returns
    more than 1 row") whenever a+b != s, and is valid otherwise;
  - a stray quote is a syntax error; a plain number is valid.

PHPSURVEYOR_MODE:
  vuln          PHPSurveyor 0.98, errors displayed.
  vuln_nounion  errors displayed, but a filter answers any request containing
                UNION with a blank page — the boolean proof cannot run, the
                quote + control branch (QoD 75) carries the detection.
  alwayswarn    not vulnerable: a broken install that prints the warning on
                every request, the control included — must stay clean.
  patched       PHPSurveyor 0.991: sid is validated as an integer.
  (/survey/ answers the pages; /phpsurveyor/admin/export.php exercises the admin dir.)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PHPSURVEYOR_MODE", "patched")
PAGES = {"/survey/browse.php", "/phpsurveyor/admin/export.php"}

BOOL_RE = re.compile(r"^(\d+) and 1=IF\((\d+)\+(\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\)$", re.I)

HEAD = ("<html>\n<head>\n<title>PHPSurveyor</title>\n"
        "<link rel=\"stylesheet\" type=\"text/css\" href=\"styles/default/adminstyle.css\">\n"
        "</head>\n<body>\n"
        "<table width='100%' border='0' bgcolor='#555555'><tr><td align='center'>"
        "<font color='white'><b>PHPSurveyor Administration</b></font></td></tr></table>\n")
SUMMARY = ("<table width='100%' align='center' bgcolor='#DDDDDD' border='0'>"
           "<tr><td><b>Survey:</b></td><td>No survey selected</td></tr></table>\n")
FOOT = ("<table width='100%' bgcolor='#555555'><tr><td align='center'>"
        "<font size='1' color='white'>PHPSurveyor Version 0.98</font></td></tr></table>\n"
        "</body>\n</html>\n")
WARN = ("<br />\n<b>Warning</b>:  mysql_num_rows(): supplied argument is not a valid MySQL "
        "result resource in <b>/var/www/html/phpsurveyor/admin/browse.php</b> on line <b>{line}</b><br />\n")

def query_fails(sid):
    """True when `... WHERE sid=<sid>` is broken SQL on MariaDB."""
    if re.fullmatch(r"\d+", sid):
        return False
    m = BOOL_RE.match(sid)
    if m:
        return int(m.group(2)) + int(m.group(3)) != int(m.group(4))
    return True  # quote, stray text: syntax error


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
        sid = qs.get("sid", [""])[0]
        if MODE == "patched":
            # 0.991: non-numeric sid is rejected before any query runs.
            if sid and not re.fullmatch(r"\d+", sid):
                self._send(200, HEAD + "<p>Invalid survey id.</p>\n" + FOOT)
                return
        if MODE == "vuln_nounion" and "union" in sid.lower():
            self._send(200, HEAD + FOOT)
            return
        fails = MODE == "alwayswarn" or (sid != "" and query_fails(sid))
        if not fails:
            self._send(200, HEAD + SUMMARY + FOOT)
            return
        out = [HEAD]
        for line in (208, 212, 216):
            out.append(WARN.format(line=line))
        out.append(SUMMARY + FOOT)
        self._send(200, "".join(out))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
