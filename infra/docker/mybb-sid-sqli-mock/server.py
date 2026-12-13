#!/usr/bin/env python3
"""MyBB mock — /mybb/search.php?action=results&sid[0]=<hash> array parameter error.

MYBBSID_MODE:
  vuln     an array sid prints the PHP error from db_mysqli.php, a plain string sid does not
  patched  search.php returns an ordinary page
  always   every request prints the error (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("MYBBSID_MODE", "patched")
ERR = ("<br />Warning: mysqli_real_escape_string() expects parameter 2 to be string, array given in "
       "/var/www/mybb/inc/db_mysqli.php on line 1024<br />")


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
        if u.path != "/mybb/search.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if MODE == "always" or (MODE == "vuln" and "sid[0]=" in q):
            return self._send(200, "<html><body>MyBB Search" + ERR + "</body></html>")
        self._send(200, "<html><body>MyBB Search Results</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
