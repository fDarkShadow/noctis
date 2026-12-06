#!/usr/bin/env python3
"""BrowserCRM mock — CVE-2011-5214 PATH_INFO XSS in index.php.

BCRM_MODE:
  vuln     the login page prints PATH_INFO raw in the form action
  patched  the same page HTML-encodes it
  echo     not BrowserCRM: catch-all 200 page echoing the decoded URL raw
           (generic reflector) — the feed must stay clean
BCRM_DIR: install dir (default "" = web root, e.g. /browsercrm)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("BCRM_MODE", "patched")
BASE = os.environ.get("BCRM_DIR", "").rstrip("/")

PAGE = """<html><head><title>BrowserCRM</title></head>
<body><h1>BrowserCRM</h1>
<p>Welcome, please log in</p>
<form method="post" action="%s"><input name="login[username]"><input type="password" name="login[password]"></form>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            self._send(200, "<html><body>You requested %s</body></html>" % path)
            return
        idx = BASE + "/index.php"
        if path == idx or path.startswith(idx + "/"):
            info = path[len(idx):]
            shown = info if MODE == "vuln" else html.escape(info)
            self._send(200, PAGE % (idx + shown))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
