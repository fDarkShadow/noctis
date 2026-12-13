#!/usr/bin/env python3
"""Ad Manager Pro advertiser.php password reminder mock (no CVE).

ADMGR_MODE
  vuln     the e-mail field is printed back unencoded
  patched  the e-mail field is HTML-encoded
  blanket  accept-all echo: the whole POST body is printed back verbatim for every request
ADMGR_DIR  install folder, default "/ad"; other paths answer 404 (blanket answers everywhere)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ADMGR_MODE", "patched")
DIR = os.environ.get("ADMGR_DIR", "/ad").rstrip("/")
FOOT = '<p>Powered by <a href="http://www.phpwebscripts.com">Ad Manager Pro</a></p>'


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
        if urlsplit(self.path).path == DIR + "/index.php":
            return self._send(200, "<html><body><h1>Ads</h1>" + FOOT + "</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if MODE == "blanket":
            return self._send(200, "<html>" + raw + "</html>")
        if urlsplit(self.path).path != DIR + "/advertiser.php":
            return self._send(404, "Not found")
        form = parse_qs(raw, keep_blank_values=True)
        email = form.get("email", [""])[0]
        shown = email if MODE == "vuln" else html.escape(email)
        self._send(200, '<html><body><form><input name="email" value="%s"/></form>%s</body></html>' % (shown, FOOT))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
