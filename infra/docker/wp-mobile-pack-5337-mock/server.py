#!/usr/bin/env python3
# Mock for CVE-2014-5337 — WordPress Mobile Pack <= 2.0.1,
# wp-content/plugins/wordpress-mobile-pack/export/content.php (no authentication).
#
# The real script answers ?content=exportarticles&callback=<name> with a JSONP
# document: <name>([{"id":..,"title":..,"author":..,"date":..,"description":..}, ...])
# listing every article, password-protected ones included.
#
# WPMP_MODE
#   vuln     : the behaviour above (callback echoed as the JSONP function name).
#   patched  : a fixed plugin — the export requires a token, answers 403.
#   static   : always answers the same fixed document wrapped in "x(...)",
#              whatever the callback — the feed must stay clean.
#   echo     : a honeypot that answers EVERY request 200 with the raw request
#              inside <pre> — the feed must stay clean.
# WPMP_DIR : WordPress install path, default "/wordpress"; other paths answer 404.
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPMP_MODE", "patched")
DIR = os.environ.get("WPMP_DIR", "/wordpress")
SCRIPT = DIR + "/wp-content/plugins/wordpress-mobile-pack/export/content.php"

ARTICLES = (
    '[{"id":"12","title":"Private roadmap","author":"admin","date":"2014-07-30 10:12:00",'
    '"description":"Password protected post body"},'
    '{"id":"1","title":"Hello world!","author":"admin","date":"2014-07-01 09:00:00",'
    '"description":"Welcome to WordPress."}]'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            raw = html.escape(self.requestline)
            self._send(200, "<html><body><pre>" + raw + "</pre></body></html>")
            return
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "Not found")
            return
        q = parse_qs(parts.query)
        if q.get("content", [""])[0] != "exportarticles":
            self._send(200, "", "application/javascript")
            return
        cb = q.get("callback", [""])[0]
        if MODE == "vuln":
            if not re.fullmatch(r"[A-Za-z0-9_.]{1,64}", cb):
                self._send(400, "bad callback")
                return
            self._send(200, cb + "(" + ARTICLES + ")", "application/javascript")
        elif MODE == "static":
            self._send(200, "x(" + ARTICLES + ")", "application/javascript")
        else:
            self._send(403, "Forbidden")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
