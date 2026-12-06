#!/usr/bin/env python3
"""SetSeed CMS mock — CVE-2011-5116 (/setseed-hub/ loggedInUser cookie SQL injection).

SETSEED_MODE:
  vuln     unescaped loggedInUser cookie: an odd number of quotes prints a MySQL syntax error.
  patched  cookie escaped — never an error.
  any      prints the MySQL error for ANY quote, even a balanced pair (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SETSEED_MODE", "patched")
DIRS = ("", "/setseed", "/cms")
ERR = ("You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '%s' at line 1")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookie=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in [d + "/" for d in DIRS] or path == "/":
            return self._send(200, "<html><body>SetSeed</body></html>", cookie="PHPSESSID=abc123def; path=/")
        if not any(path == d + "/setseed-hub/" for d in DIRS):
            return self._send(404, "Not found")
        jar = SimpleCookie()
        jar.load(self.headers.get("Cookie", ""))
        # PHP urldecodes cookie values
        user = unquote(jar["loggedInUser"].value) if "loggedInUser" in jar else ""
        odd = user.count("'") % 2 == 1
        if (MODE == "vuln" and odd) or (MODE == "any" and "'" in user):
            return self._send(200, "<html><body>%s</body></html>" % (ERR % user))
        return self._send(200, "<html><body><h1>SetSeed hub</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
