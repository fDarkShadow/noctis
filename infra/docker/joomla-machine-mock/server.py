#!/usr/bin/env python3
"""Joomla! com_machine Itemid SQL injection mock (no CVE).

MACHINE_MODE
  vuln     a quote in Itemid prints a MySQL error
  patched  Itemid is cast to a number, no error
  blanket  honeypot: every request prints the MySQL error
MACHINE_DIR  install folder, default "" (web root); other paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MACHINE_MODE", "patched")
DIR = os.environ.get("MACHINE_DIR", "").rstrip("/")
PAGE = "<html><head><meta name=\"generator\" content=\"Joomla! - Open Source Content Management\"/></head><body><h1>Queries</h1>%s</body></html>"
ERR = ("<br />You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '\\'' at line 1")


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
        item = (q.get("Itemid") or [""])[0]
        if q.get("option", [""])[0] == "com_machine" and (MODE == "blanket" or (MODE == "vuln" and "'" in item)):
            return self._send(200, PAGE % ERR)
        self._send(200, PAGE % "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
