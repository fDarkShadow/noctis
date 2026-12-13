#!/usr/bin/env python3
"""ActualAnalyzer Lite aa.php "ant" cookie command injection mock.

The mock never runs a shell: for the cookie `ant=ping -c N 127.0.0.1` (or `-n N` in win mode) it waits N-1 seconds,
as ping to the loopback address would.

ACTUALANALYZER_MODE:
  vuln     Linux ping (-c N) is run: the reply takes N-1 seconds
  win      Windows ping (-n N) is run (the -c form is an error and returns at once)
  patched  aa.php ignores the cookie and answers at once
  slow     honeypot: every aa.php request takes 3 s whatever the cookie
  other    not ActualAnalyzer: admin.php has no product text
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ACTUALANALYZER_MODE", "patched")
DIRS = ("", "/actualanalyzer", "/statistics", "/lite")
PING = re.compile(r"ping (-[cn]) (\d+) 127\.0\.0\.1")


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
        path = urlsplit(self.path).path
        if path in [d + "/admin.php" for d in DIRS]:
            text = "<html><body>Login</body></html>" if MODE == "other" else \
                "<html><head><title>ActualAnalyzer Lite - Admin</title></head><body><h1>>ActualAnalyzer Lite</h1></body></html>"
            return self._send(200, text)
        if path in [d + "/aa.php" for d in DIRS]:
            if MODE == "slow":
                time.sleep(3)
            elif MODE in ("vuln", "win"):
                m = PING.search(self.headers.get("Cookie", ""))
                want = "-c" if MODE == "vuln" else "-n"
                if m and m.group(1) == want:
                    time.sleep(min(max(int(m.group(2)) - 1, 0), 9))
            return self._send(200, "<html><body>ok</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
