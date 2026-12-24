#!/usr/bin/env python3
# MALTRAIL_MODE: vuln (runs the sleep / callback of the user name), patched (0.55, user name kept as text),
# blocked (0.53, command not run), slow (0.53, every login is slow), other (not Maltrail, all logins slow on ';')
import os
import re
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("MALTRAIL_MODE", "patched")
VERSION = "0.55" if MODE == "patched" else "0.53"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<html><head><title>Sign in</title></head></html>")
            return
        self._send(200, "<html><head><title>Maltrail</title></head><body>"
                        "Powered by <b>M</b>altrail (v<b>%s</b>)</body></html>" % VERSION)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        user = urllib.parse.parse_qs(raw).get("username", [""])[0]
        if MODE == "slow":
            time.sleep(9)
        if MODE in ("vuln", "other"):
            sleep = re.search(r"`sleep (\d+)`", user)
            if sleep:
                time.sleep(min(int(sleep.group(1)), 10))
        if MODE == "vuln":
            call = re.search(r"`curl -s (\S+) \|\|", user)
            if call:
                try:
                    urllib.request.urlopen(call.group(1), timeout=5).read()
                except OSError:
                    pass
        self._send(401, "Login failed")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
