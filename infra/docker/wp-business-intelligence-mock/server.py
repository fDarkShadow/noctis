#!/usr/bin/env python3
"""WordPress Business Intelligence Lite mock — view.php `t` blind SQL injection.

Serves /wp-content/plugins/wp-business-intelligence-lite/view.php?t=<n>
(also under /wordpress and /blog). In vuln mode t is spliced into the SQL as
a number, so `1 AND SLEEP(d)` sleeps d seconds.

WPBI_MODE:
  vuln     injectable
  patched  t is cast to an integer: no delay
  tarpit   not injectable, but every request containing SLEEP is held 9 s
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("WPBI_MODE", "patched")
SLEEP_RE = re.compile(r"^\d+\s+AND\s+SLEEP\((\d+)\)$", re.I)
SCRIPT = "/wp-content/plugins/wp-business-intelligence-lite/view.php"
BASES = ("/wordpress", "/blog")
PAGE = "<html><body><h1>Report</h1><p>No data.</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        for b in BASES:
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path == SCRIPT:
            t = parse_qs(url.query, keep_blank_values=True).get("t", [""])[0]
            if MODE == "tarpit" and "sleep" in url.query.lower():
                time.sleep(9)
            elif MODE == "vuln":
                m = SLEEP_RE.match(t)
                if m:
                    time.sleep(int(m.group(1)))
            return self._send(200, PAGE)
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
