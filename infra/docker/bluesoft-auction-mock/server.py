#!/usr/bin/env python3
"""BlueSoft Auction Site Script mock — item.php id parameter SQL injection.

BLUESOFT_MODE:
  vuln     id is placed in "WHERE id=<id>": a non-matching row prints a MySQL "Unable to jump to row" warning,
           "AND 1=1" / "AND 1=2" are evaluated.
  patched  id is cast to an integer: never an SQL error.
  always   honeypot printing a MySQL error on every item.php request (control request fails -> clean).
BLUESOFT_DIR  install folder, default "/script".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BLUESOFT_MODE", "patched")
DIR = os.environ.get("BLUESOFT_DIR", "/script")
ERR = "<b>Warning</b>: mysql_result(): Unable to jump to row 0 on MySQL result index 7 in <b>item.php</b>"
COND = re.compile(r"^\s*(-?\d+)(?:\s+AND\s+(\d+)=(\d+))?\s*$", re.I)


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
        if u.path == DIR + "/index.php":
            return self._send(200, "<html><title>BlueSoft Auction Script</title><body>Welcome</body></html>")
        if u.path != DIR + "/item.php":
            return self._send(404, "Not Found")
        raw = parse_qs(u.query, keep_blank_values=True).get("id", [""])[0]
        if MODE == "always":
            return self._send(200, "<html><body>" + ERR + "</body></html>")
        if MODE == "patched":
            m = re.match(r"\s*(-?\d+)", raw)
            found = bool(m) and int(m.group(1)) == 1
        else:
            m = COND.match(raw)
            if not m:
                return self._send(200, "<html><body><b>Warning</b>: You have an error in your SQL syntax; check the manual</body></html>")
            found = int(m.group(1)) == 1 and (m.group(2) is None or m.group(2) == m.group(3))
        self._send(200, "<html><body>" + ("<h1>Item 1</h1>" if found else ERR if MODE == "vuln" else "No such item") + "</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
