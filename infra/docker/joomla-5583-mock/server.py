#!/usr/bin/env python3
"""Joomla idna_convert example.php lang XSS mock (CVE-2013-5583).

JOOMLA5583_MODE:
  vuln     example.php prints lang unencoded inside an attribute
  patched  lang is HTML-encoded
  echo     honeypot: example.php prints every query value unencoded and carries the "phlyLabs" credit
JOOMLA5583_DIR: install path, default ""; other paths answer 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("JOOMLA5583_MODE", "patched")
DIR = os.environ.get("JOOMLA5583_DIR", "")
CREDIT = "<p>Copyright <a href=\"http://phlylabs.de\">phlyLabs</a> Berlin</p>"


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
        if parts.path != DIR + "/libraries/idna_convert/example.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "echo":
            self._send(200, "<html><body>%s %s</body></html>" % (" ".join(params.values()), CREDIT))
            return
        lang = params.get("lang", "en")
        if MODE != "vuln":
            lang = html.escape(lang)
        self._send(200, "<html><body><form><input type=\"hidden\" name=\"lang\" value=\"%s\"></form>%s</body></html>" % (lang, CREDIT))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
