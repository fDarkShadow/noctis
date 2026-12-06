#!/usr/bin/env python3
"""Mock Joomla! JEvents 1.5.0 com_events — year parameter SQL injection.

Vuln mode: index.php?option=com_events&task=view_year&year=' prints the PHP
array_merge() warning that follows the failed query; a numeric year renders the
calendar. Patched mode: the year is cast to int, never a warning. Other paths: 404.
"""
import os
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JEVENTS_MODE", "patched") == "vuln"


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
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/index.php" and q.get("option") == ["com_events"] and q.get("task") == ["view_year"]:
            year = q.get("year", ["2010"])[0]
            if VULN_MODE and not year.isdigit():
                self._send(200, "<html><body><br />\n<b>Warning</b>:  array_merge() [<a href='function.array-merge'>"
                           "function.array-merge</a>]: Argument #1 is not an array in <b>/var/www/components/"
                           "com_events/events.php</b> on line 212<br />\n<div>Events</div></body></html>")
            else:
                self._send(200, "<html><body><div class='events'>Events %s</div></body></html>" % (year if year.isdigit() else "2010"))
            return
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
