#!/usr/bin/env python3
"""BlueSoft Social Networking CMS mock — user_profile.php photo_id SQL injection.

BSCMS_MODE:
  vuln     a single quote in photo_id prints a MySQL syntax error in the page.
  patched  photo_id is cast to an integer: never an error.
  echo     honeypot printing the whole query string on every page (no database error).
BSCMS_DIR  install folder, default "/cms".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("BSCMS_MODE", "patched")
DIR = os.environ.get("BSCMS_DIR", "/cms")
HOME = ("<html><body><h1>Welcome</h1><p>The Social Networking CMS</p>"
        "<div>Powered By <a href=\"http://www.shopbluesoft.com\">ShopBlueSoft.com</a></div></body></html>")
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"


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
        if u.path == DIR + "/index.php":
            return self._send(200, HOME)
        if u.path == DIR + "/user_profile.php":
            q = parse_qs(u.query, keep_blank_values=True)
            pid = q.get("photo_id", [""])[0]
            body = "<html><body><h1>Photo</h1>"
            if MODE == "vuln" and "'" in pid:
                body += "<b>" + ERR + " for the right syntax to use near '" + "'" + "' at line 1</b>"
            return self._send(200, body + "</body></html>")
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
