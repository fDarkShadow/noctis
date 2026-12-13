#!/usr/bin/env python3
"""Joomla! Contact Form Maker id SQL injection mock (no CVE).

CFM_MODE
  vuln      index.php?option=com_contactformmaker&view=contactformmaker&id=1'<text> prints the MySQL syntax error quoting the value
  patched   the id is cast to an integer, no error
  catchall  every request prints the error (also without the quote)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CFM_MODE", "patched")


def warn(near):
    return ("<br />\n<b>Warning</b>: mysql_fetch_array(): You have an error in your SQL syntax; check the manual that "
            "corresponds to your MySQL server version for the right syntax to use near '%s' at line 1<br />\n" % near)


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
            self._send(200, "<html>" + warn("1'x") + "</html>")
        elif u.path == "/index.php":
            q = parse_qs(u.query)
            val = q.get("id", [""])[0]
            bad = MODE == "vuln" and q.get("option") == ["com_contactformmaker"] and "'" in val
            self._send(200, "<html><h1>Contact Form Maker</h1>" + (warn(val.split("'", 1)[1]) if bad else "") + "</html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
