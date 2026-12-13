#!/usr/bin/env python3
"""Joomla! Multi Calendar editevent calid XSS mock (CVE-2013-5953).

MULTICAL5953_MODE:
  vuln     editevent prints the raw calid inside a JavaScript string of the page
  patched  quotes, slashes and angle brackets of calid are escaped
  echo     honeypot without the component marker: every path prints the raw query string
  echomark honeypot that also carries the ">Calendar" marker: every path prints it plus the raw query string
MULTICAL5953_DIR: Joomla folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MULTICAL5953_MODE", "patched")
DIR = os.environ.get("MULTICAL5953_DIR", "")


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

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % unquote(parts.query))
            return
        if MODE == "echomark":
            self._send(200, "<html><body><h1>>Calendar</h1>%s</body></html>" % unquote(parts.query))
            return
        q = parse_qs(parts.query, keep_blank_values=True)
        if parts.path != DIR + "/index.php" or q.get("option") != ["com_multicalendar"] \
                or q.get("task") != ["editevent"]:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        calid = q.get("calid", [""])[0]
        if MODE != "vuln":
            for ch in ("\\", '"', "'", "<", ">", "/"):
                calid = calid.replace(ch, "\\" + ch)
        self._send(200, "<html><head><title>Edit event</title></head><body><h1>>Calendar</h1>"
                        '<script>var calid = "%s";</script></body></html>' % calid)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
