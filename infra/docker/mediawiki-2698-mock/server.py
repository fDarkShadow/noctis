#!/usr/bin/env python3
"""MediaWiki uselang parameter XSS mock (CVE-2012-2698).

MEDIAWIKI2698_MODE:
  vuln     <dir>/index.php/Main_Page writes uselang raw into the body class attribute
  patched  uselang is HTML-encoded (single quote -> &#x27;)
  echo     honeypot: every path prints every query value unencoded, with a MediaWiki mention
MEDIAWIKI2698_DIR: wiki folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MEDIAWIKI2698_MODE", "patched")
DIR = os.environ.get("MEDIAWIKI2698_DIR", "").rstrip("/")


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
            self._send(200, "<html><body>MediaWiki %s</body></html>" % " ".join(params.values()))
            return
        if parts.path != DIR + "/index.php/Main_Page":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        lang = params.get("uselang", "en")
        if MODE != "vuln":
            lang = html.escape(lang)
        self._send(200, "<html><head><title>Main Page - Wiki</title></head>"
                        "<body class='mediawiki ltr' lang='%s'><div id='footer'>Powered by "
                        "<a href='//www.mediawiki.org/'>MediaWiki</a></div></body></html>" % lang)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
