#!/usr/bin/env python3
"""WordPress Feed plugin news_dt.php nid SQL injection mock (no CVE).

FEEDND_MODE
  vuln     a quote in nid prints a mysql_fetch_array warning
  patched  nid is cast to a number, no warning
  blanket  honeypot: every request prints the warning
FEEDND_DIR  install folder, default "" (web root); other paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FEEDND_MODE", "patched")
DIR = os.environ.get("FEEDND_DIR", "").rstrip("/")
PAGE = "<html><body><h1>Feed news</h1><div class=\"posts\">none</div>%s</body></html>"
ERR = ("<br />\n<b>Warning</b>:  mysql_fetch_array() expects parameter 1 to be resource, boolean given in "
       "<b>/var/www/wp-content/plugins/feed/news_dt.php</b> on line <b>12</b><br />")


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
        if u.path != DIR + "/wp-content/plugins/feed/news_dt.php":
            return self._send(404, "Not found")
        nid = (parse_qs(u.query, keep_blank_values=True).get("nid") or [""])[0]
        if MODE == "blanket" or (MODE == "vuln" and "'" in nid):
            return self._send(200, PAGE % ERR)
        self._send(200, PAGE % "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
