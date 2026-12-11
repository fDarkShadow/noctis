#!/usr/bin/env python3
"""CubeCart mock — CVE-2010-4903 (index.php searchStr SQL injection).

Emulates index.php?_a=viewCat&searchStr=... . An odd number of quotes breaks the
query and the page prints MySQL's syntax error with the failing statement.

CUBECART_MODE:
  vuln     unescaped searchStr, error shown with the CubeCart_search statement (QoD 75).
  patched  searchStr escaped — never an error.
  other    not CubeCart: any quote prints a bare MySQL error without the statement.
  any      echoes the CubeCart error for ANY quote, even a balanced pair (must stay clean).

CVE-2005-0442 (index.php language XSS) reuses these modes on /upload/index.php and
/index.php: vuln reflects `language` raw, patched HTML-escapes it, other serves a
static page, any reflects every query value raw (an echo server — must stay clean).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CUBECART_MODE", "patched")
DIRS = ("", "/store", "/cubecart", "/shop", "/cart", "/upload")
ERR = ("You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '%s' at line 1")
STMT = "<br />&gt; SELECT id FROM CubeCart_search WHERE searchstr='%s' AND type='cat'"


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
        u = urlsplit(self.path)
        if not any(u.path == d + "/index.php" for d in DIRS):
            return self._send(404, "Not found")
        qs = parse_qs(u.query, keep_blank_values=True)
        lang = qs.get("language", [None])[0]
        if lang is not None and "searchStr" not in qs:
            if MODE == "vuln":
                return self._send(200, "<html><body>Language: %s</body></html>" % lang)
            if MODE == "patched":
                return self._send(200, "<html><body>Language: %s</body></html>" % html.escape(lang))
        if MODE == "any" and qs and "searchStr" not in qs:
            vals = " ".join(v for vs in qs.values() for v in vs)
            return self._send(200, "<html><body>%s</body></html>" % vals)
        s = parse_qs(u.query, keep_blank_values=True).get("searchStr", [""])[0]
        odd = s.count("'") % 2 == 1
        if MODE == "vuln" and odd:
            return self._send(200, "<html><body>%s%s</body></html>" % (ERR % s, STMT % s))
        if MODE == "any" and "'" in s:
            return self._send(200, "<html><body>%s%s</body></html>" % (ERR % s, STMT % s))
        if MODE == "other" and "'" in s:
            return self._send(200, "<html><body>%s</body></html>" % (ERR % s))
        return self._send(200, "<html><body><h1>Store</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
