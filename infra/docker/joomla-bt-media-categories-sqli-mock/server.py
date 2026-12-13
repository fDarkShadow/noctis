#!/usr/bin/env python3
"""Joomla! BT Media component categories SQL injection mock.

BTMEDIA_MODE:
  vuln     index.php?option=com_bt_media prints a MySQL syntax error echoing a marker in categories[0] and a quote in Itemid
  patched  the values are cast to integers, the page renders normally
  echo     honeypot: every request prints the syntax error
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BTMEDIA_MODE", "patched")
ERR = "<b>Warning</b>: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' in table jos_%s"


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
        q = parse_qs(u.query)
        cat = q.get("categories[0]", ["1"])[0]
        item = q.get("Itemid", ["1"])[0]
        if MODE == "echo":
            return self._send(200, ERR % ("SQL-INJECTION-TEST", "bt_media"))
        if u.path != "/index.php" or q.get("option", [""])[0] != "com_bt_media":
            return self._send(404, "Not found")
        if MODE == "vuln" and not (cat.isdigit() and item.isdigit()):
            return self._send(200, ERR % (cat[:40], "bt_media"))
        self._send(200, "<html><body>Media</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
