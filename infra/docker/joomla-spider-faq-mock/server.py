#!/usr/bin/env python3
"""Joomla! com_spiderfaq spiderfaqmultiple theme error-based SQL injection mock (no CVE).

SFAQ_MODE
  vuln     an injected duplicate-key subquery makes the page print a MySQL error that holds the built text
  patched  theme is cast to an integer, nothing injectable
  echo     catch-all: prints the whole URL and the error banner in every page, evaluates nothing
SFAQ_DIR  install folder, default "" (web root); other paths answer 404 (echo answers everywhere)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SFAQ_MODE", "patched")
DIR = os.environ.get("SFAQ_DIR", "").rstrip("/")
CONCAT = re.compile(r"concat\(user\(\),0x([0-9a-fA-F]+),0x7e\)", re.I)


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
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><b>Error:</b> spiderfaq " + html.escape(unquote(self.path)) + "</html>")
        if u.path != DIR + "/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        if q.get("option", [""])[0] != "com_spiderfaq":
            return self._send(200, "<html>Joomla!</html>")
        theme = q.get("theme", [""])[0].replace(" ", "")
        if MODE == "vuln":
            m = CONCAT.search(theme)
            if m:
                text = "root@localhost" + bytes.fromhex(m.group(1)).decode("latin-1") + "~1"
                return self._send(200, "<html><b>Error:</b> spiderfaq: Duplicate entry '%s' for key 'group_key'</html>" % html.escape(text, quote=False))
        self._send(200, "<html><div class=\"faq\">No questions</div></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
