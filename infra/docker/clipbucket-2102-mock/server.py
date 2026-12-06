#!/usr/bin/env python3
"""ClipBucket view_item.php mock — CVE-2015-2102 (blind SQLi in `item`).

index.php links to view_item.php?item=<key>&type=photos&collection=<n>. The
lookup is built from `item`; the shape a scanner sends,
    <key>' AND SLEEP(n) AND 'x'='x
sleeps n seconds once and matches no row.

CB_MODE:
  vuln     item reaches the SQL query
  patched  item sanitised: no delay
  tarpit   not vulnerable, a WAF holds every request containing "SLEEP" 9 s
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("CB_MODE", "patched")
SLEEP_RE = re.compile(r"^[0-9a-zA-Z]+\'\s+AND\s+SLEEP\((\d+)\)\s+AND\s+\'(\w+)\'=\'\2$", re.I)
INDEX = (
    "<html><head><title>ClipBucket</title></head><body><h1>Photos</h1>"
    "<a href=\"/upload/view_item.php?item=a1b2c3d4&type=photos&collection=12\">pic</a>"
    "</body></html>"
)
ITEM = "<html><body><div class=\"photo\"><img src=\"p.jpg\"></div></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/upload/index.php":
            return self._send(200, INDEX)
        if url.path == "/upload/view_item.php":
            if MODE == "tarpit" and "sleep" in url.query.lower():
                time.sleep(9)
                return self._send(200, ITEM)
            item = parse_qs(url.query, keep_blank_values=True).get("item", [""])[0]
            if MODE == "vuln":
                m = SLEEP_RE.match(item)
                if m:
                    time.sleep(int(m.group(1)))
            return self._send(200, ITEM)
        return self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
