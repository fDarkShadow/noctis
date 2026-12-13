#!/usr/bin/env python3
"""WordPress WHOIS plugin wp-whois-ajax.php ms parameter XSS mock (CVE-2011-5194).

WHOIS5194_MODE:
  vuln     <dir>/wp-content/plugins/wordpress-whois-search/wp-whois-ajax.php?cmd=wpwhoisform prints ms unencoded
  patched  ms is HTML-encoded
  echo     honeypot: every path prints every query value unencoded (the witness must suppress it)
WHOIS5194_DIR: WordPress folder, default ""; other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WHOIS5194_MODE", "patched")
DIR = os.environ.get("WHOIS5194_DIR", "")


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
        if parts.path != DIR + "/wp-content/plugins/wordpress-whois-search/wp-whois-ajax.php" or params.get("cmd") != "wpwhoisform":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        action = params.get("ms", "")
        if MODE != "vuln":
            action = html.escape(action)
        self._send(200, "<html><body><div>page</div><p>whois</p>%s</body></html>" % action)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
