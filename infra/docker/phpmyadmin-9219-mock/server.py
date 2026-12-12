#!/usr/bin/env python3
"""phpMyAdmin url.php url XSS mock (CVE-2014-9219).

PMA9219_MODE:
  vuln     url.php puts the raw url inside a JavaScript string of the redirection page
  patched  quotes, backslashes and angle brackets of url are backslash-escaped
  echo     honeypot: every path prints the raw query string
PMA9219_DIR: install folder, default "/phpmyadmin"; other paths answer 404 (echo mode answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PMA9219_MODE", "patched")
DIR = os.environ.get("PMA9219_DIR", "/phpmyadmin")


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
            self._send(200, "<html><body><script>%s</script></body></html>" % unquote(parts.query))
            return
        if parts.path != DIR + "/url.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        url = parse_qs(parts.query, keep_blank_values=True).get("url", [""])[0]
        if MODE != "vuln":
            for ch in ("\\", "'", '"', "<", ">"):
                url = url.replace(ch, "\\" + ch)
        self._send(200, "<html><head><title>phpMyAdmin</title></head><body>"
                        "<script type=\"text/javascript\">window.onload=function(){window.location='%s';}</script>"
                        "</body></html>" % url)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
