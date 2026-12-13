#!/usr/bin/env python3
"""WordPress Level Four Storefront: getsortmanufacturers.php puts "id" into a mysql_query() call unescaped.

LFSF_MODE:
  vuln         a quote in "id" makes PHP print the failed mysql_query() warning for the script
  patched      id is cast to an integer, a clean page is always shown
  alwayserror  every request prints the same warning (control must reject it)
LFSF_DIR  WordPress folder, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("LFSF_MODE", "patched")
DIR = os.environ.get("LFSF_DIR", "")
PATH = DIR + "/wp-content/plugins/levelfourstorefront/getsortmanufacturers.php"
ERR = ("<br />\n<b>Warning</b>:  mysql_query() [<a href='function.mysql-query'>function.mysql-query</a>]: "
       "You have an error in your SQL syntax in <b>/var/www/wp-content/plugins/levelfourstorefront/"
       "getsortmanufacturers.php</b> on line 14<br />\n")
OK = "<html><body><ul><li>Manufacturer A</li></ul></body></html>"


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path != PATH:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        elif MODE == "alwayserror" or (MODE == "vuln" and "'" in params.get("id", "")):
            self._send(200, ERR + OK)
        else:
            self._send(200, OK)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
