#!/usr/bin/env python3
"""Mock Nagios XI — CVE-2018-10735 NagiosQL commandline.php `cname` SQLi.

Vuln mode (Nagios XI <= 5.4.12): /nagiosql/admin/commandline.php issues the
login redirect but keeps executing (CVE-2018-8733), runs
    SELECT command_line FROM tbl_command WHERE id='<cname>'
with `cname` concatenated verbatim (CVE-2018-10735) and echoes the column in the
302 body. The mock emulates MySQL for the one query shape the feed sends: a
UNION SELECT concat(md5(<int>)) that properly closes the quote and comments
out the rest; the digest is computed here, as MySQL would.
Patched mode (5.4.13): unauthenticated NagiosQL requests get 403 Forbidden.
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("NAGIOSXI_MODE", "patched") == "vuln"

SCRIPT = "/nagiosql/admin/commandline.php"
# id='<cname>' — the injection must close the quote, UNION SELECT our
# expression and comment out the trailing quote.
UNION_MD5 = re.compile(
    r"^[^']*'\s+union\s+(?:all\s+)?select\s+concat\(\s*md5\(\s*(\d+)\s*\)\s*\)\s*(?:#|--\s).*$",
    re.IGNORECASE | re.DOTALL,
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if not VULN_MODE:
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
            return
        cname = parse_qs(parts.query, keep_blank_values=True).get("cname", [""])[0]
        m = UNION_MD5.match(cname)
        if m:
            out = hashlib.md5(m.group(1).encode()).hexdigest()
        else:
            # no row for a plain / malformed id
            out = "&nbsp;"
        self._send(302, out, extra={"Location": "/nagiosxi/login.php?redirect=/nagiosql/admin/commandline.php"})

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
