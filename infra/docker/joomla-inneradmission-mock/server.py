#!/usr/bin/env python3
"""Joomla! com_inneradmission id SQL injection mock (no CVE).

INNERADM_MODE
  vuln     a quote in id prints a MySQL syntax error with the query text
  patched  id is cast to a number, no error
  blanket  honeypot: every request prints the MySQL error
INNERADM_DIR  install folder, default "" (web root); other paths answer 404
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("INNERADM_MODE", "patched")
DIR = os.environ.get("INNERADM_DIR", "").rstrip("/")


def error_page(ident):
    q = "SELECT * FROM jos_inneradmission WHERE id='%s' (option=com_inneradmission)" % ident
    return ("<html><body><h1>Error</h1>You have an error in your SQL syntax; check the manual that "
            "corresponds to your MySQL server version for the right syntax to use near 'a'' at line 1 "
            "SQL=" + html.escape(q, quote=False) + "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        if q.get("option", [""])[0] != "com_inneradmission":
            return self._send(200, "<html>Joomla!</html>")
        ident = q.get("id", [""])[0]
        if MODE == "blanket" or (MODE == "vuln" and "'" in ident):
            return self._send(200, error_page(ident))
        self._send(200, "<html><body><h1>Admission</h1><p>No entry</p></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
