#!/usr/bin/env python3
"""Backdoored Piwik 1.9.2 core/Loader.php mock.

PIWIK_MODE:
  vuln     core/Loader.php?s=1&g=system('echo NOCTIS$((a+b))') prints the shell result
  patched  Loader.php ignores g
  echo     honeypot: every URL is reflected in a 200 page (decoded)
PIWIK_DIR  optional install sub-directory (e.g. /piwik)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PIWIK_MODE", "patched")
DIR = os.environ.get("PIWIK_DIR", "")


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
            return self._send(200, "<html><body>%s</body></html>" % unquote(self.path))
        if parts.path != DIR + "/core/Loader.php":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        q = parse_qs(parts.query)
        g = q.get("g", [""])[0]
        m = re.fullmatch(r"system\('echo NOCTIS\$\(\((\d+)\+(\d+)\)\)'\)", g)
        if MODE == "vuln" and q.get("s") == ["1"] and m:
            self._send(200, "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2))))
        else:
            self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
