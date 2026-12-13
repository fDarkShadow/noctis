#!/usr/bin/env python3
"""WordPress crawlrate-tracker / yolink-search mock — SQL injection in two plugin files.

WPCY_MODE:
  vuln     a single quote in page_url (crawlrate-tracker) or page (yolink-search) prints a MySQL syntax error.
  patched  both parameters are escaped: never an error.
  echo     honeypot printing the whole query string on every page (no database error).
WPCY_DIR  install folder, default "/blog".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("WPCY_MODE", "patched")
DIR = os.environ.get("WPCY_DIR", "/blog")
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
ROUTES = {
    DIR + "/wp-content/plugins/crawlrate-tracker/sbtracking-chart-data.php": "page_url",
    DIR + "/wp-content/plugins/yolink-search/includes/bulkcrawl.php": "page",
}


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
            return self._send(200, "<html><body><pre>" + unquote_plus(u.query) + "</pre></body></html>")
        param = ROUTES.get(u.path)
        if param is None:
            return self._send(404, "Not Found")
        value = parse_qs(u.query, keep_blank_values=True).get(param, [""])[0]
        body = "<html><body>[]"
        if MODE == "vuln" and "'" in value:
            body += "<b>" + ERR + " for the right syntax to use near '" + chr(39) * 2 + " at line 1</b>"
        self._send(200, body + "</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
