#!/usr/bin/env python3
"""phux Download Manager mock — download.php `file` SQL injection (CVE-2012-0980).

Emulates the public index page and download.php?file=<v>, whose value reaches
the lookup query unescaped. A failing query makes PHP 5 print
"mysql_num_rows(): supplied argument is not a valid MySQL result resource".
Query outcome follows MySQL 4.1+ / MariaDB:
  - `<n>' AND 1=IF(a+b=s,1,(SELECT 1 UNION SELECT 2)) AND '1'='1` (string
    context) / `<n> AND 1=IF(...)` (numeric context) fails whenever a+b != s;
  - a value with a stray quote is a syntax error.

PHUX_MODE:
  vuln          string context:  ... WHERE file='<v>'
  vuln_numeric  numeric context: ... WHERE id=<v>
  alwayswarn    not vulnerable: a page that prints the warning on every
                request, control included — must stay clean.
  patched       value escaped before the query.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("PHUX_MODE", "patched")
PREFIXES = ("", "/download_manager", "/phux")
WARN = ("<br />\n<b>Warning</b>:  mysql_num_rows(): supplied argument is not a valid "
        "MySQL result resource in <b>/var/www/download.php</b> on line <b>12</b><br />\n")
BOOL = (r"(\d+)(?:' AND | AND )1=IF\((\d+)\+(\d+)=(\d+),1,"
        r"\(SELECT 1 UNION SELECT 2\)\)( AND '1'='1)?")


def query_fails(v):
    if MODE == "alwayswarn":
        return True
    m = re.fullmatch(BOOL, v, re.I)
    if m:
        quoted = v[len(m.group(1))] == "'"
        # a string-context payload needs the quote-closing tail, numeric none
        if quoted != (MODE == "vuln") or bool(m.group(5)) != quoted:
            return True
        return int(m.group(2)) + int(m.group(3)) != int(m.group(4))
    if MODE == "vuln":
        return "'" in v
    return not re.fullmatch(r"\d+", v)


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
        path = url.path
        for p in PREFIXES[1:]:
            if path.startswith(p + "/"):
                path = path[len(p):]
        if path in ("/index.php", "/"):
            self._send(200, "<html><head><title>Downloads</title></head><body>"
                       "<h1><a href='http://phux.org'>phux.org's</a></h1><h2>Public Download Center</h2><ul><li><a href='download.php?file=1'>readme.txt</a></li></ul>"
                       "</body></html>")
        elif path == "/download.php":
            v = parse_qs(url.query, keep_blank_values=True).get("file", [""])[0]
            body = "<html><body>"
            if MODE != "patched" and query_fails(v):
                body += WARN
            body += "<p>File not found.</p></body></html>"
            self._send(200, body)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
