#!/usr/bin/env python3
"""XAMPP lang.php write-into-lang.tmp mock (CVE-2013-2586).

XAMPP_MODE:
  vuln     lang.php?<value> stores <value> in lang.tmp and answers 302
  patched  lang.php only accepts known language codes; anything else leaves lang.tmp unchanged
  echo     honeypot: every path answers 200 with the same HTML page
XAMPP_DIR: folder holding lang.php / lang.tmp, default "/xampp" ("" = web root).
"""
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("XAMPP_MODE", "patched")
DIR = os.environ.get("XAMPP_DIR", "/xampp")
LANGS = {"en", "de", "fr", "es", "it", "nl", "pt", "ja", "zh", "pl", "ru"}
STATE = {"lang": "en"}
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>XAMPP</body></html>")
        elif parts.path == DIR + "/lang.tmp":
            with LOCK:
                self._send(200, STATE["lang"])
        elif parts.path == DIR + "/lang.php":
            value = unquote(parts.query)
            with LOCK:
                if MODE == "vuln" or value in LANGS:
                    STATE["lang"] = value
            self._send(302, "", {"Location": DIR + "/index.php"})
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
