#!/usr/bin/env python3
"""ClipBucket v5 mock: start page and the photo search (CVE-2026-96272).

vuln    a SLEEP(n) in a quote-breaking search term delays the answer by 2n seconds
patched the term is escaped: no delay
slow    every term naming SLEEP takes the same 3 seconds (not a vulnerability)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CLIPBUCKET_MODE", "patched")
HOME = '<!DOCTYPE html><html><head><meta name="copyright" content="ClipBucketV5, maintained by Oxygenz"></head><body></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, HOME)
        if url.path != "/search_result.php":
            return self._send(404, "Not found")
        term = parse_qs(url.query).get("query", [""])[0]
        sleep = re.search(r"SLEEP\((\d)\)", term)
        if sleep and MODE == "vuln" and "'" in term:
            time.sleep(2 * int(sleep.group(1)))
        elif sleep and MODE == "slow":
            time.sleep(3)
        return self._send(200, "<html><body>No results found</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
