#!/usr/bin/env python3
"""MyBB 1.6.4 mock — "collapsed" cookie backdoor (CVE-2011-10018).

vuln:    index.php emulates the compromised 1.6.4 package: the cookie's "collapsed"
         value is URL-decoded (as PHP's $_COOKIE does), split on "|", and the element
         after the 23 numeric entries is "evaluated". Only the two statement forms a
         scanner sends are emulated: print(md5(<int>))?> and phpinfo()?>.
patched: index.php ignores the cookie (clean 1.6.4 / 1.6.5 package) and renders the
         normal board index.
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

VULN_MODE = os.environ.get("MYBB_MODE", "patched") == "vuln"

INDEX = (
    "<!DOCTYPE html>\n<html><head><title>Forums - Index</title></head>\n"
    "<body><div id=\"container\"><h1>Forums</h1>\n"
    "<table class=\"tborder\"><tr><td class=\"thead\">My Category</td></tr>\n"
    "<tr><td>My Forum</td></tr></table>\n"
    "<div id=\"copyright\">Powered By <a href=\"http://www.mybb.com\">MyBB</a>, "
    "&copy; 2002-2011 MyBB Group</div></div></body></html>\n"
)


def collapsed_cookie(header):
    for part in (header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == "collapsed":
            return unquote(value)
    return None


def backdoor_eval(code):
    m = re.fullmatch(r"\s*print\(md5\((\d+)\)\)\s*\?>", code)
    if m:
        return hashlib.md5(m.group(1).encode()).hexdigest()
    if re.fullmatch(r"\s*phpinfo\(\)\s*\?>", code):
        return "<html><head><title>phpinfo()</title></head><body>PHP Version 5.3.8</body></html>"
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.php", "/forum/index.php", "/forum/"):
            out = ""
            col = collapsed_cookie(self.headers.get("Cookie"))
            if VULN_MODE and col is not None:
                parts = col.split("|")
                if len(parts) > 23:
                    out = backdoor_eval(parts[23])
            self._send(200, out + INDEX)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
