#!/usr/bin/env python3
"""X-News (xqus.com flat-file PHP news script) mock — db/users.txt disclosure (CVE-2002-1656).

X-News <= 1.1 stores its accounts in <dir>/db/users.txt as
    user_id|username|md5(password)|mail|user_level
lines and nothing stops the web server from serving that file; x_news.php
prints the news with a "Powered by <a href='http://www.xqus.com'>x-news</a>"
footer.

XNEWS_MODE
  vuln      x_news.php is served and db/users.txt returns the account lines.
  patched   x_news.php is served, db/users.txt is denied (403, the
            "Deny from all" fix), so the product is present but not exposed.
  honeypot  like patched for the real file, but ANY path ending in
            /db/users.txt (absent folders included) returns account lines —
            a blanket responder the feed's control must reject.
XNEWS_DIR (default /x-news) — install folder ("" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("XNEWS_MODE", "patched")
DIR = os.environ.get("XNEWS_DIR", "/x-news").rstrip("/")

PAGE = (
    "<html><head><title>News</title></head><body>\n"
    "<table width=\"100%\"><tr><td><b>Site launched</b> - 2002-03-10<br>"
    "Welcome to our news page.</td></tr></table>\n"
    "<p><font size=\"1\">Powered by <a href='http://www.xqus.com'>x-news</a></font></p>\n"
    "</body></html>\n"
)

# Fake accounts (md5 of throw-away strings, not real passwords).
USERS = (
    "1|admin|5f4dcc3b5aa765d61d8327deb882cf99|admin@example.com|3\n"
    "2|editor|e10adc3949ba59abbe56e057f20f883e|editor@example.com|2\n"
)

FORBIDDEN = (
    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>403 Forbidden</title>"
    "</head><body><h1>Forbidden</h1><p>You don't have permission to access this resource.</p></body></html>\n"
)
NOT_FOUND = (
    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>404 Not Found</title>"
    "</head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>\n"
)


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
        path = urlsplit(self.path).path
        if path == DIR + "/x_news.php":
            self._send(200, PAGE)
        elif path == DIR + "/db/users.txt":
            if MODE in ("vuln", "honeypot"):
                self._send(200, USERS, "text/plain")
            else:
                self._send(403, FORBIDDEN)
        elif MODE == "honeypot" and path.endswith("/db/users.txt"):
            self._send(200, USERS, "text/plain")
        else:
            self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
