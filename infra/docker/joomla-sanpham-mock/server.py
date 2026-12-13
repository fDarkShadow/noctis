#!/usr/bin/env python3
"""Joomla! Sanpham kindid SQL injection mock (no CVE).

SP_MODE
  vuln      index.php?option=com_sanpham&view=sanpham&kindid=' prints the MySQL syntax error
  patched   the kindid is cast to an integer, no error
  catchall  every request prints the error (also without the quote)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SP_MODE", "patched")
WARN = "<br />\n<b>Warning</b>: mysql_fetch_array(): You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1<br />\n"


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
        if MODE == "catchall":
            self._send(200, "<html>" + WARN + "</html>")
        elif u.path == "/index.php":
            q = parse_qs(u.query)
            kindid = q.get("kindid", [""])[0]
            bad = MODE == "vuln" and q.get("option") == ["com_sanpham"] and kindid.endswith("'")
            self._send(200, "<html><h1>Sanpham</h1>" + (WARN if bad else "") + "</html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
