#!/usr/bin/env python3
"""PHP-Fusion downloads.php cat_id parameter XSS mock (CVE-2012-6043).

PF6043_MODE:
  vuln     <dir>/downloads.php prints the cat_id parameter unencoded
  patched  cat_id is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (no PHP-Fusion footer)
PF6043_DIR: Install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PF6043_MODE", "patched")
DIR = os.environ.get("PF6043_DIR", "")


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
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/downloads.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        search = params.get("cat_id", "")
        if MODE != "vuln":
            search = html.escape(search)
        self._send(200, "<html><head><title>Downloads</title></head>"
                        '<body><form><input name="cat_id" value="%s"></form><div>Powered by <a href="https://www.php-fusion.co.uk">PHP-Fusion</a></div></body></html>' % search)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
