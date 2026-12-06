#!/usr/bin/env python3
"""Citrix NFuse 1.x mock — CVE-2002-0504 NFuse_Application parameter XSS.

NFuse 1.6 and earlier print the getLastError() text for an unknown application
named in NFuse_Application (launch.asp / launch.jsp) without HTML encoding.

NFUSE_MODE:
  vuln     launch.asp and launch.jsp print the application name raw
  patched  the same pages HTML-encode it
  echo     not NFuse: a catch-all 200 page echoing the decoded URL raw
           (generic reflector) — the feed must stay clean
  echo_drop  echo on launch* paths, connection dropped on any other path
           (reflector whose control request fails) — must stay clean
NFUSE_DIR: install dir (default "" = web root, e.g. /Citrix/NFuse)
NFUSE_FIXED: comma list of pages (asp, jsp) that behave as patched in vuln
  mode — one vector at a time.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("NFUSE_MODE", "patched")
BASE = os.environ.get("NFUSE_DIR", "").rstrip("/")
FIXED = {x.strip() for x in os.environ.get("NFUSE_FIXED", "").lower().split(",") if x.strip()}

PAGES = {
    (BASE + "/launch.asp").lower(): "asp",
    (BASE + "/launch.jsp").lower(): "jsp",
}

PAGE = """<html><head><title>Citrix NFuse - Application Launch</title></head>
<body bgcolor="#FFFFFF">
<img src="images/nfuse_logo.gif" alt="Citrix NFuse"><br>
<table width="100%%"><tr><td class="error">
<b>Error:</b> %s
</td></tr></table>
<a href="applist.%s">Return to the application list</a>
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
        self.send_header("Server", "Microsoft-IIS/5.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo_drop" and not u.path.lower().rsplit("/", 1)[-1].startswith("launch"):
            self.close_connection = True
            self.connection.close()
            return
        if MODE in ("echo", "echo_drop"):
            self._send(200, "<html><body><p>Page not found: " + unquote(self.path) + "</p></body></html>")
            return

        page = PAGES.get(u.path.lower())
        if page is None:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")
            return

        q = {k.lower(): v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        app = q.get("nfuse_application", "")
        if MODE != "vuln" or page in FIXED:
            app = html.escape(app, quote=True)
        msg = "The application %s is not available. Contact your administrator." % app
        self._send(200, PAGE % (msg, page))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
