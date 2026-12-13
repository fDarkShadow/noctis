#!/usr/bin/env python3
"""WordPress IP Logger plugin map-details.php lat SQL injection mock (no CVE).

IPLOG_MODE
  vuln     a quote in lat prints a MySQL error
  patched  lat is cast to a number, no error
  blanket  honeypot: every request prints the MySQL error
IPLOG_DIR  install folder, default "" (web root); other paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("IPLOG_MODE", "patched")
DIR = os.environ.get("IPLOG_DIR", "").rstrip("/")
PAGE = "<html><body><h1>IP map</h1><div class=\"map\">no data</div>%s</body></html>"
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
        if u.path != DIR + "/wp-content/plugins/ip-logger/map-details.php":
            return self._send(404, "Not found")
        lat = (parse_qs(u.query, keep_blank_values=True).get("lat") or [""])[0]
        if MODE == "blanket" or (MODE == "vuln" and "'" in lat):
            return self._send(200, PAGE % ERR)
        self._send(200, PAGE % "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
