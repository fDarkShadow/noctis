#!/usr/bin/env python3
"""Xdebug mock (CVE-2015-10141): phpinfo() page and XDEBUG_SESSION cookie. No debugger is run.

XDEBUG_MODE:
  vuln       2.5.5, remote_enable and remote_connect_back on, phpinfo.php exposed
  patched    3.x: session cookie without expiry, no phpinfo page
  cookie     2.x without a phpinfo page
  newer      phpinfo shows 2.9.8 (outside the affected range)
  off        phpinfo shows 2.5.5 with remote_connect_back off
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XDEBUG_MODE", "patched")


def phpinfo():
    version = "2.9.8" if MODE == "newer" else "2.5.5"
    back = "Off" if MODE == "off" else "On"
    row = '<tr><td class="e">%s</td><td class="v">%s</td><td class="v">%s</td></tr>\n'
    return ('<h2><a name="module_xdebug">xdebug</a></h2>\n<table>\n'
            '<tr><td class="e">Version </td><td class="v">%s </td></tr>\n' % version
            + row % ("xdebug.remote_connect_back", back, back)
            + row % ("xdebug.remote_enable", "On", "On") + "</table>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path, _, query = self.path.partition("?")
        code, body, cookie = 200, "hello\n", None
        if path == "/phpinfo.php" and MODE in ("vuln", "newer", "off"):
            body = phpinfo()
        elif path != "/":
            code, body = 404, "Not found"
        found = re.match(r"XDEBUG_SESSION_START=([0-9a-z-]+)$", query)
        if found:
            cookie = "XDEBUG_SESSION=%s; path=/" % found[1]
            if MODE != "patched":
                cookie = "XDEBUG_SESSION=%s; expires=Fri, 25-Dec-2026 01:10:35 GMT; Max-Age=3600; path=/" % found[1]
        data = body.encode()
        self.send_response(code)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Set-Cookie", "PHPSESSID=abc; path=/")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
