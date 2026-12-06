#!/usr/bin/env python3
"""OTRS FAQ package public interface mock — CVE-2016-5843 (LanguageIDs SQLi).

Emulates /otrs/public.pl from an OTRS install with the FAQ package:
  GET  ?Action=PublicFAQExplorer          → the public FAQ explorer page
  POST Action=PublicFAQSearch&Subaction=Search&...&LanguageIDs=<v>
                                          → search result page

FAQ < 2.3.6 / 4.0.5 / 5.0.5 (Kernel/System/FAQ.pm FAQSearch) joins the
LanguageIDs array, unquoted, into
  ... AND i.f_language_id IN (<LanguageIDs>) ...
The fixed releases quote every ID as an integer, so a non-numeric value
never reaches the SQL text.

OTRS_MODE:
  vuln     the LanguageIDs value lands in the WHERE clause; a derived-table
           SLEEP(n) (OTRS_DB=mysql) or a scalar PG_SLEEP(n) subquery
           (OTRS_DB=postgresql) delays the reply by n seconds — like the real
           database, which evaluates either form exactly once
  patched  non-integer LanguageIDs are dropped (fixed FAQ release)
  tarpit   not vulnerable, but every request whose body mentions SLEEP is
           held for a constant 8 s (WAF / IPS tarpit) — must stay clean
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OTRS_MODE", "patched")
DB = os.environ.get("OTRS_DB", "mysql")

EXPLORER = """<!DOCTYPE html>
<html>
<head>
<title>FAQ - Explorer - OTRS 5</title>
</head>
<body class="NoJavaScript">
<div id="Header"><h1>FAQ Explorer</h1></div>
<div class="ContentColumn">
<a href="/otrs/public.pl?Action=PublicFAQSearch">Search</a>
<ul class="Tablelike"><li><a href="/otrs/public.pl?Action=PublicFAQZoom;ItemID=1">welcome</a></li></ul>
</div>
</body>
</html>
"""

RESULTS = """<!DOCTYPE html>
<html>
<head>
<title>FAQ - Search - OTRS 5</title>
</head>
<body>
<div class="ContentColumn"><h2>Search Results</h2>
<table class="DataTable"><tbody>%s</tbody></table>
</div>
</body>
</html>
"""

MYSQL_SLEEP = re.compile(
    r"\(\s*SELECT\s+\*\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\s*\(\s*(\d+)\s*\)\s*\)\s*\)\s*\w+\s*\)", re.I
)
PG_SLEEP = re.compile(r"=\s*\(\s*SELECT\s+\d+\s+FROM\s+PG_SLEEP\s*\(\s*(\d+)\s*\)\s*\)", re.I)


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, params):
        action = (params.get("Action") or [""])[0]
        if action == "PublicFAQExplorer":
            return self._send(200, EXPLORER)
        if action == "PublicFAQSearch" and (params.get("Subaction") or [""])[0] == "Search":
            return self._search(params)
        return self._send(200, EXPLORER.replace("FAQ - Explorer", "Login"))

    def _search(self, params):
        ids = params.get("LanguageIDs") or []
        raw = " ".join(ids)
        if MODE == "tarpit" and "sleep" in raw.lower():
            time.sleep(8)
        elif MODE == "vuln":
            # What the vulnerable FAQSearch builds — the value is the SQL text.
            where = "i.f_language_id IN (%s)" % ", ".join(ids)
            m = (MYSQL_SLEEP if DB == "mysql" else PG_SLEEP).search(where)
            if m:
                time.sleep(min(int(m.group(1)), 15))
        # patched: Quote($_, 'Integer') — non-numeric IDs never reach SQL.
        return self._send(200, RESULTS % "<tr><td>No data found.</td></tr>")

    def _path_ok(self):
        return urlsplit(self.path).path in ("/otrs/public.pl",)

    def do_GET(self):
        if not self._path_ok():
            return self._send(404, "Not Found", "text/plain")
        self._route(parse_qs(urlsplit(self.path).query, keep_blank_values=True))

    def do_POST(self):
        if not self._path_ok():
            return self._send(404, "Not Found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1")
        self._route(parse_qs(body, keep_blank_values=True))


if __name__ == "__main__":
    serve(Handler, Server)
