#!/usr/bin/env python3
"""PHP-Fusion 7.02.05 mock — CVE-2013-1803 (downloads.php orderby SQL injection).

vuln:    the orderby parameter is concatenated unquoted into the ORDER BY clause, so a
         stray quote makes MySQL fail and the error (echoing the SQL near the quote) is
         printed in the page.
patched: 7.02.06 only accepts a fixed list of sort columns; anything else is ignored.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("PHPFUSION_MODE", "patched") == "vuln"
COLUMNS = {"download_id", "download_title", "download_count", "download_datestamp"}

PAGE = (
    "<!DOCTYPE html><html><head><title>PHP-Fusion Powered Website - Downloads</title>"
    "<meta name='generator' content='PHP-Fusion 7.02.05'></head><body>"
    "<div class='panel'>{content}</div>"
    "<footer>Powered by <a href='http://www.php-fusion.co.uk'>PHP-Fusion</a> copyright</footer>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/downloads.php":
            self._send(404, "Not found", "text/plain")
            return
        q = parse_qs(url.query)
        orderby = q.get("orderby", [""])[0]
        if VULN_MODE and "'" in orderby:
            near = orderby[orderby.index("'"):]
            err = ("You have an error in your SQL syntax; check the manual that corresponds to your "
                   "MySQL server version for the right syntax to use near '%s LIMIT 0,15' at line 1" % near)
            self._send(200, PAGE.format(content="<p>" + err.replace("<", "&lt;") + "</p>"))
            return
        self._send(200, PAGE.format(content="<h3>Downloads</h3><p>No downloads.</p>"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
