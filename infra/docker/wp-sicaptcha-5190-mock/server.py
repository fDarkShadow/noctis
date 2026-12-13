#!/usr/bin/env python3
"""WordPress SI CAPTCHA Anti-Spam test page PATH_INFO reflected XSS mock (CVE-2014-5190).

WPSICAPTCHA_MODE:
  vuln     <dir>/wp-content/plugins/si-captcha-for-wordpress/captcha-secureimage/test/index.php/<x> prints <x> raw
  patched  the path information is HTML-encoded
  echo     honeypot without the plugin heading: every path prints its decoded path
WPSICAPTCHA_DIR: blog folder, default "/wordpress"; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPSICAPTCHA_MODE", "patched")
DIR = os.environ.get("WPSICAPTCHA_DIR", "/wordpress")
PAGE = DIR + "/wp-content/plugins/si-captcha-for-wordpress/captcha-secureimage/test/index.php"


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
        path = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % path)
            return
        if path == PAGE or path.startswith(PAGE + "/"):
            extra = path[len(PAGE):]
            if MODE != "vuln":
                extra = html.escape(extra)
            self._send(200, "<html><body><h2>CAPTCHA PHP Requirements Test</h2>"
                            "<form action=\"%s\"><p>GD library: ok</p></form></body></html>" % (PAGE + extra))
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
