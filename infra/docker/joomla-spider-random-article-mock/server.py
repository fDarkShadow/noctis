#!/usr/bin/env python3
"""Joomla! Spider Random Article com_rand catID SQL injection mock (no CVE).

SRA_MODE
  vuln     a quote in catID prints a MySQL syntax error that echoes the value
  patched  catID is escaped, no error
  blanket  honeypot: every request prints the MySQL error
SRA_DIR  install folder, default "" (web root); other paths answer 404
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SRA_MODE", "patched")
DIR = os.environ.get("SRA_DIR", "").rstrip("/")


def error_page(cat):
    return ("<html><body>You have an error in your SQL syntax; check the manual that corresponds to your "
            "MySQL server version for the right syntax to use near '" + html.escape(cat, quote=False) +
            "' at line 1</body></html>")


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
        if q.get("option", [""])[0] != "com_rand":
            return self._send(200, "<html>Joomla!</html>")
        cat = q.get("catID", [""])[0]
        if MODE == "blanket" or (MODE == "vuln" and "'" in cat):
            return self._send(200, error_page(cat.partition("'")[2]))
        self._send(200, "<html><body><article>No article</article></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
