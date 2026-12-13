#!/usr/bin/env python3
"""Ollance Member Login Script cookie SQL injection mock (no CVE).

OLL_MODE
  vuln      members/index.php evaluates "' or N=M #" in the LMUSERNAME cookie as the login query would (true = logged in)
  patched   the cookies are escaped, no bypass
  catchall  members/index.php always shows the Logout link
"""
import os
import re
from urllib.parse import unquote_plus
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OLL_MODE", "patched")
COND = re.compile(r"^' or (\d+)=(\d+) #$")
LOGIN = "<html><body>Powered by <a href=\"http://www.ollance.com\">Ollance</a> >Ollance Member Login Script<</body></html>"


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

    def _cookie(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return unquote_plus(v)
        return ""

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/login.php":
            self._send(200, LOGIN)
        elif path == "/members/index.php":
            m = COND.match(self._cookie("LMUSERNAME"))
            ok = MODE == "catchall" or (MODE == "vuln" and m and m.group(1) == m.group(2))
            self._send(200, "<html><a href=\"logout.php\">Logout</a></html>" if ok else "<html>Please log in</html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
