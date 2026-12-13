#!/usr/bin/env python3
"""Psychoblogger shouts.php shoutlimit SQL injection mock.

PSYB_MODE
  vuln     shouts.php?shoutlimit=' prints a MySQL syntax error
  patched  the shoutlimit parameter is cast to a number
  always   the SQL error is printed on every request (the control must keep it clean)
  nobanner vulnerable shouts.php, but index.php has no Psychoblogger footer
PSYB_DIR (default "") is the directory the blog is served under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("PSYB_MODE", "patched")
DIR = os.environ.get("PSYB_DIR", "").rstrip("/")
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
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
        if u.path == DIR + "/index.php":
            foot = "" if MODE == "nobanner" else "<p>Powered by <a href='http://psychoblogger.example/'>Psychoblogger</a></p>"
            return self._send(200, "<html><body>Blog %s</body></html>" % foot)
        if u.path == DIR + "/shouts.php":
            lim = parse_qs(u.query).get("shoutlimit", [""])[0]
            if MODE == "always" or (MODE in ("vuln", "nobanner") and "'" in lim):
                return self._send(200, "<html>%s near '%s'</html>" % (ERR, lim))
            return self._send(200, "<html>Shouts</html>")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
