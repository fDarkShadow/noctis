#!/usr/bin/env python3
"""Support Incident Tracker index.php id XSS mock (CVE-2012-2235).

SIT2235_MODE:
  vuln     <dir>/index.php prints the id parameter unencoded
  patched  id is HTML-encoded
  echo     honeypot: every path prints every query value unencoded, with a Support Incident Tracker mention
SIT2235_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SIT2235_MODE", "patched")
DIR = os.environ.get("SIT2235_DIR", "").rstrip("/")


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
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>Support Incident Tracker %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = params.get("id", "")
        if MODE != "vuln":
            val = html.escape(val)
        self._send(200, "<html><head><title>SiT! - Login</title></head><body><form>"
                        "<p>Please log in</p><input name='id' type='hidden' value=''></form>"
                        "<div>%s</div><div id='statusbar'><a href='http://sitracker.org/'>"
                        "Support Incident Tracker</a></div></body></html>" % val)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
