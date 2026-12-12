#!/usr/bin/env python3
"""ATutor login.php course parameter XSS mock (CVE-2005-2649).

ATUTOR2649_MODE:
  vuln     /login.php?course=<v> writes <v> unencoded into a form field
  patched  the value is HTML-encoded
  echo     honeypot: every query parameter of every path is echoed unencoded (the witness must discard it)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ATUTOR2649_MODE", "patched")


FOOT = ("<div>Web site engine's code is copyright &copy; 2005 by <a href=\"http://www.atutor.ca\">ATutor</a></div>")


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
        q = parse_qsl(parts.query, keep_blank_values=True)
        if MODE == "echo":
            self._send(200, "<html><body>%s %s</body></html>" % (" ".join(v for _, v in q), FOOT))
        elif parts.path == "/login.php":
            url = next((v for k, v in q if k == "course"), "")
            shown = url if MODE == "vuln" else html.escape(url)
            self._send(200, "<html><body><form action=\"login.php\"><input type=\"hidden\" name=\"course\" value=\"%s\" /></form>%s</body></html>" % (shown, FOOT))
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
