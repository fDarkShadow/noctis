#!/usr/bin/env python3
"""A small web site for the crawler-based feeds (http_crawl, #7253).

WEBCRAWL_MODE=vuln: a site with links, a GET form and a POST form (CGI scripts
with parameters) and a password-protected directory.
WEBCRAWL_MODE=patched: one static page with no link, form or CGI.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("WEBCRAWL_MODE", "patched") == "vuln"

HOME = """<html><head><title>Example shop</title>
<link rel="stylesheet" href="/static/site.css"></head><body>
<h1>Example shop</h1>
<a href="/about.html">About</a>
<a href="/cgi-bin/catalog.cgi?category=books&amp;page=1">Books</a>
<a href="/members/">Members</a>
<a href="/logout.php">Log out</a>
<form action="/search.php" method="get"><input name="q" value=""><input type="submit" value="Search"></form>
</body></html>"""

ABOUT = """<html><body><h2>About</h2>
<form action="/contact.php" method="post">
<input name="email"><textarea name="message"></textarea>
<select name="topic"><option value="sales">Sales</option></select>
</form><a href="/">Home</a></body></html>"""

STATIC_HOME = "<html><head><title>Welcome</title></head><body><h1>It works</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if not VULN_MODE:
            if path == "/":
                self._send(200, STATIC_HOME)
            else:
                self._send(404, "<h1>Not Found</h1>")
            return
        if path == "/":
            self._send(200, HOME)
        elif path == "/about.html":
            self._send(200, ABOUT)
        elif path in ("/cgi-bin/catalog.cgi", "/search.php", "/contact.php"):
            self._send(200, "<html><body>No results</body></html>")
        elif path.startswith("/members/"):
            self._send(401, "<h1>Authorization Required</h1>",
                       extra={"WWW-Authenticate": 'Basic realm="members"'})
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /private/\n", ct="text/plain")
        elif path == "/private/":
            self._send(403, "<h1>Forbidden</h1>")
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
