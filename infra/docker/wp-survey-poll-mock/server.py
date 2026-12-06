#!/usr/bin/env python3
"""WordPress Survey and Poll mock — CVE-2015-2090.

Emulates wp-admin/admin-ajax.php?action=ajax_survey&sspcmd=save&survey_id=<x>
where survey_id lands unquoted in an SQL statement. Only the shapes a scanner
sends are emulated: a plain integer, and the derived-table SLEEP condition
`<n> OR|AND (SELECT * FROM (SELECT(SLEEP(k)))x)` (sleeps once, SLEEP returns 0 so
the condition is false). Anything else is a hidden SQL error.

SP_MODE:
  vuln     plugin 1.1, survey_id injectable
  patched  survey_id is cast to an integer
  tarpit   not vulnerable, but a WAF holds every request containing "SLEEP"
           for the same 9 s
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SP_MODE", "patched")
AJAX = {"/wp-admin/admin-ajax.php", "/wordpress/wp-admin/admin-ajax.php"}
SLEEP_RE = re.compile(
    r"^\s*(\d+)\s+(?:AND|OR)\s+\(\s*SELECT\s+\*\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\((\d+)\)\s*\)\s*\)\s*\w+\s*\)\s*$",
    re.I,
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in AJAX:
            return self._send(404, "<html><body>Not found</body></html>")
        qs = parse_qs(url.query, keep_blank_values=True)
        if qs.get("action", [""])[0] != "ajax_survey":
            return self._send(200, "0")
        if MODE == "tarpit" and "sleep" in url.query.lower():
            time.sleep(9)
        elif MODE == "vuln":
            m = SLEEP_RE.match(qs.get("survey_id", [""])[0])
            if m:
                time.sleep(int(m.group(2)))
        return self._send(200, '{"success":false}', "application/json")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
