#!/usr/bin/env python3
# Mock for AChecker 1.2 documentation/frame_header.php XSS and user/user_create_edit.php SQL injection.
#
# ACHECKER_MODE
#   vuln     : p is reflected unescaped; id with a stray quote prints MySQL's syntax error.
#   xss      : only the XSS flaw (SQL errors are never printed).
#   sqli     : only the SQL injection (p is escaped).
#   patched  : p is escaped, id is validated.
#   blanket  : prints the MySQL error on every user/ request (the numeric control must stop it).
#   other    : front page is not AChecker, otherwise vuln behaviour.
# ACHECKER_DIR  install folder, default "/AChecker" ("" = web root); other paths answer 404.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ACHECKER_MODE", "patched")
DIR = os.environ.get("ACHECKER_DIR", "/AChecker")
ERR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        path = parts.path
        if path == DIR + "/checker/index.php":
            if MODE == "other":
                self._send(200, "<html><body><h1>Some page</h1></body></html>")
            else:
                self._send(200, "<html><head><title>Web Accessibility Checker</title></head><body>"
                                "<h1>Web Accessibility Checker<</h1><input type=submit value=\"Check Accessibility\">"
                                "<a>>Check Accessibility</a></body></html>")
        elif path == DIR + "/documentation/frame_header.php":
            p = q.get("p", "")
            if MODE in ("vuln", "xss", "other"):
                self._send(200, "<html><body><a href=\"index.php?p=%s\">Back</a></body></html>" % p)
            else:
                self._send(200, "<html><body><a href=\"index.php?p=%s\">Back</a></body></html>" % html.escape(p))
        elif path == DIR + "/user/user_create_edit.php":
            i = q.get("id", "")
            if MODE == "blanket" or (MODE in ("vuln", "sqli", "other") and "'" in i):
                self._send(200, "<html><body><div class=\"error\">%s near ''%s' at line 1</div></body></html>"
                           % (ERR, html.escape(i)))
            else:
                self._send(200, "<html><body><h2>Create user</h2></body></html>")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
