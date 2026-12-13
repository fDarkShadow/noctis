#!/usr/bin/env python3
"""BlueSoft Classifieds Script mock (under /script only).

BLUESOFT_MODE: vuln (a quote in search.php?c= prints a MySQL error) |
patched (the quote is escaped, no error) |
blanket (honeypot: every request prints a MySQL error)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BLUESOFT_MODE", "patched")
INDEX = "<html><head><title>Ads</title></head><body><h1>BlueSoft Classifieds Script</h1></body></html>"
ERR = ("<br />You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '\\'' at line 1")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.14"
    sys_version = ""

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
        parts = urlsplit(self.path)
        if parts.path == "/script/index.php":
            return self._send(200, INDEX)
        if parts.path == "/script/search.php":
            c = (parse_qs(parts.query, keep_blank_values=True).get("c") or [""])[0]
            if MODE == "blanket" or (MODE == "vuln" and "'" in c):
                return self._send(200, INDEX + ERR)
            return self._send(200, INDEX + "No results")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
