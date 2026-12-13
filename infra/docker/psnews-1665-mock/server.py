#!/usr/bin/env python3
"""PsNews index.php no parameter XSS mock (CVE-2004-1665).

PSNEWS1665_MODE:
  vuln     function=add_kom writes no unencoded; function=show_all URL-decodes no once more first
  patched  the value is HTML-encoded in both
  echo     honeypot: every query value of every path is URL-decoded twice and echoed unencoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PSNEWS1665_MODE", "patched")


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
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(unquote(v) for v in q.values()))
        elif parts.path == "/index.php" and q.get("function") in ("add_kom", "show_all"):
            no = q.get("no", "")
            if q["function"] == "show_all":
                no = unquote(no)
            shown = no if MODE == "vuln" else html.escape(no)
            self._send(200, "<html><body><h1>News</h1><p>Entry %s</p></body></html>" % shown)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
