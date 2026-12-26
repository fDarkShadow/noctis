#!/usr/bin/env python3
"""Mock for Linear eMerge E3-Series — CVE-2024-9441 forgot_password command injection.

LINEAR_EMERGE_9441_MODE:
  vuln     — `sleep N` inside backticks in login_id delays the reply by N seconds, and a `wget URL` in them fetches
             URL with its empty $() removed (nothing is executed)
  patched  — login_id is taken as a plain string, replies at once
  tarpit   — every login_id holding a backtick is delayed by the same 6 s (WAF-like negative control)
  catchall — every request answers 200 at once
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LINEAR_EMERGE_9441_MODE", "patched")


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
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = (query.get("c"), query.get("m"))
        if MODE != "catchall" and (url.path != "/index.php" or route != (["user"], ["forgot_password"])):
            self._send(404, "Not found")
            return
        login = parse_qs(raw).get("login_id", [""])[0]
        if MODE == "vuln":
            m = re.search(r"`sleep (\d)`", login)
            if m:
                time.sleep(int(m.group(1)))
            m = re.search(r"`wget -q -T 5 -O /dev/null (http://[^|`]+)\|\|", login)
            if m:
                try:
                    urllib.request.urlopen(m.group(1).replace("$()", ""), timeout=5).close()
                except OSError:
                    pass
        elif MODE == "tarpit" and "`" in login:
            time.sleep(6)
        self._send(200, "<html><body>If the account exists, a message was sent.</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
