#!/usr/bin/env python3
"""Joomla com_aist mock — contact_id parameter SQL injection.

AIST_MODE:
  vuln     the contact_id parameter is placed in the SQL query: a 36-column UNION SELECT whose fifth column is
           CONCAT(0x4e4f43544953,A*B) shows NOCTIS<A*B> in the page (the product is computed here).
  patched  the id parameter is cast to an integer: no injected value is ever shown.
  echo     honeypot printing the whole query string on every page (never a computed value).
AIST_DIR  install folder, default "".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("AIST_MODE", "patched")
DIR = os.environ.get("AIST_DIR", "")
UNION = re.compile(r"CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\)", re.I)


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
        if MODE == "echo":
            return self._send(200, "<html><body>" + unquote_plus(u.query) + "</body></html>")
        if u.path != DIR + "/index.php":
            return self._send(404, "Not Found")
        q = parse_qs(u.query, keep_blank_values=True)
        extra = ""
        if MODE == "vuln" and q.get("option", [""])[0] == "com_aist" and q.get("view", [""])[0] == "vacancylist":
            m = UNION.search(q.get("contact_id", [""])[0])
            if m:
                extra = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body><h1>Vacancies</h1><div class=\"photo\">%s</div></body></html>" % extra)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
