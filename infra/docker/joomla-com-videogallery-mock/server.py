#!/usr/bin/env python3
"""Joomla com_videogallery mock — Itemid parameter SQL injection.

VGAL_MODE:
  vuln     a single quote in Itemid prints a MySQL syntax error in the page.
  patched  Itemid is cast to an integer: never an error.
  echo     honeypot printing the whole query string on every page (no database error).
VGAL_DIR  install folder, default "".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("VGAL_MODE", "patched")
DIR = os.environ.get("VGAL_DIR", "")
HOME = "<html><body><h1>Video gallery</h1></body></html>"
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near line 1"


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
            return self._send(200, HOME + "<pre>" + unquote_plus(u.query) + "</pre>")
        if u.path == DIR + "/index.php" and parse_qs(u.query).get("option", [""])[0] == "com_videogallery":
            q = parse_qs(u.query, keep_blank_values=True)
            pid = q.get("Itemid", [""])[0]
            body = "<html><body><h1>Videos</h1>"
            if MODE == "vuln" and "'" in pid:
                body += "<b>" + ERR + "</b>"
            return self._send(200, body + "</body></html>")
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
