#!/usr/bin/env python3
"""a Joomla site mock — Joomla com_x-shop idd parameter SQL injection.

XSHOP_MODE:
  vuln     the parameter is placed inside a quoted SQL string: a lone quote prints a PHP mysql_fetch_row warning, a doubled quote does not.
  patched  the parameter is escaped: never an SQL error.
  always   honeypot printing a PHP mysql_fetch_row warning on every request to the vulnerable page (control fails -> clean).
XSHOP_DIR  install folder, default "/joomla".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("XSHOP_MODE", "patched")
DIR = os.environ.get("XSHOP_DIR", "/joomla")
ERR = "<b>Warning</b>:  mysql_fetch_row(): supplied argument is not a valid MySQL result"
GATE = "<html><head><meta name=\"generator\" content=\"Joomla! - Open Source Content Management\" /></head><body>Home</body></html>"
SINK = {"path": "/index.php", "fixed": {"option": "com_x-shop", "action": "artdetail"}, "param": "idd", "keys": ["com_x-shop"]}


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
        if u.path == DIR + "/index.php" and not any(k in u.query for k in SINK.get("keys", [])):
            return self._send(200, GATE)
        if "pathre" in SINK:
            m = re.match(SINK["pathre"], u.path[len(DIR):]) if u.path.startswith(DIR) else None
            if not m:
                return self._send(404, "Not Found")
            raw = unquote(m.group(1))
        else:
            if u.path != DIR + SINK["path"]:
                return self._send(404, "Not Found")
            q = parse_qs(u.query, keep_blank_values=True)
            if any(q.get(k, [None])[0] != v for k, v in SINK["fixed"].items()):
                return self._send(200, GATE)
            raw = q.get(SINK["param"], [""])[0]
        if MODE == "always" or (MODE == "vuln" and "'" in raw.replace("''", "")):
            return self._send(200, "<html><body>" + ERR + "</body></html>")
        self._send(200, "<html><body>0 results</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
