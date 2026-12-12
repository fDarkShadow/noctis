#!/usr/bin/env python3
"""Tiki Wiki tiki-cookie-jar.php show_errors stored XSS mock (CVE-2011-4551).

TIKI_MODE:
  vuln     tiki-cookie-jar.php?show_errors=y&xss=... stores xss in the PHPSESSID session;
           tiki-index.php prints it raw
  patched  the stored value is HTML-encoded when printed
  global   vulnerable, but one state shared by every visitor (control must catch it)
  echo     honeypot: every path prints the raw query string and the Cookie header
TIKI_DIR: install folder, default ""; other paths answer 404 (echo mode answers everywhere).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TIKI_MODE", "patched")
DIR = os.environ.get("TIKI_DIR", "").rstrip("/")
SESSIONS = {}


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

    def _sid(self):
        m = re.search(r"PHPSESSID=([0-9a-zA-Z]+)", self.headers.get("Cookie", ""))
        sid = m.group(1) if m else "anon"
        return "shared" if MODE == "global" else sid

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s %s</body></html>" % (
                unquote(parts.query), self.headers.get("Cookie", "")))
            return
        if parts.path == DIR + "/tiki-cookie-jar.php":
            q = parse_qs(parts.query, keep_blank_values=True)
            if q.get("show_errors", [""])[0] == "y":
                SESSIONS[self._sid()] = {"show_errors": "y", "xss": q.get("xss", [""])[0]}
            self._send(200, "<html><body>cookie jar</body></html>")
        elif parts.path == DIR + "/tiki-index.php":
            st = SESSIONS.get(self._sid(), {})
            xss = st.get("xss", "")
            if MODE != "vuln" and MODE != "global":
                xss = html.escape(xss)
            self._send(200, "<html><head><title>Tiki</title><style>/* %s */</style></head><body>"
                            "<script>var jqueryTiki = { show_errors: '%s' };</script>"
                            "<h1>HomePage</h1></body></html>" % (xss, st.get("show_errors", "n")))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
