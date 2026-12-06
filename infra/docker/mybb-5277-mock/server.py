#!/usr/bin/env python3
"""MyBB Advanced Forum Signatures (afsignatures) mock — signature.php SQL injection
(CVE-2011-5277 afs_type and friends, CVE-2011-5278 afs_bar_right).

vuln:    the POSTed afs_* fields land unsanitised in a query; a stray quote makes the "database"
         fail and MyBB prints its SQL error page quoting the text after the quote.
         AFS_VULN_PARAMS limits which fields are injectable (default "afs_type,afs_bar_right").
         AFS_ANY=1 prints the error for ANY quote, but never quotes the request text (must stay clean).
patched: fields are escaped; every request returns the signature image page.
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("AFS_MODE", "patched") == "vuln"
VULN_PARAMS = set(os.environ.get("AFS_VULN_PARAMS", "afs_type,afs_bar_right").split(","))
ANY = os.environ.get("AFS_ANY", "") == "1"
PATHS = ("/signature.php", "/forum/signature.php")


def error_page(msg, query):
    return (
        "<html><head><title>MyBB SQL Error</title></head><body><div id=\"content\"><h2>MyBB SQL Error</h2>"
        "<div id=\"error\"><p>MyBB has experienced an internal SQL error and cannot continue.</p>"
        "<dl><dt>SQL Error:</dt><dd>%s</dd><dt>Query:</dt><dd>%s</dd></dl></div></div></body></html>"
        % (escape(msg), escape(query))
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path not in PATHS:
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        return self._send(200, "<html><body>signature</body></html>")

    def do_POST(self):
        if urlsplit(self.path).path not in PATHS:
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        n = int(self.headers.get("Content-Length", "0") or 0)
        q = dict(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        for k, val in q.items():
            if "'" not in val or not k.startswith("afs_"):
                continue
            query = "SELECT * FROM mybb_afs_settings WHERE %s='%s'" % (k, val)
            if VULN_MODE and k in VULN_PARAMS:
                tail = val.split("'", 1)[1]
                return self._send(200, error_page(
                    "1064 - You have an error in your SQL syntax; check the manual that corresponds to "
                    "your MySQL server version for the right syntax to use near '%s' at line 1" % tail, query))
            if ANY:
                return self._send(200, error_page(
                    "1064 - You have an error in your SQL syntax; check the manual for the right syntax "
                    "to use near '' at line 1", "SELECT 1"))
        return self._send(200, "<html><body>signature image</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
