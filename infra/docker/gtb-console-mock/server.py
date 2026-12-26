#!/usr/bin/env python3
# GTB Central Console /ccapi.php mock (CVE-2024-22108).
# GTB_MODE: vuln (runs pg_sleep), patched (rejects a non numeric userId), slow (every answer is late), other.
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GTB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other" or url.path != "/ccapi.php":
            return self._send(404, "Not found", "text/html")
        query = parse_qs(url.query)
        delay = re.fullmatch(r"-1;SELECT pg_sleep\((\d+)\);SELECT 1/0\Z", query.get("userId", [""])[0])
        if MODE == "slow":
            time.sleep(7)
        elif MODE == "vuln" and query.get("action") == ["setTermsHash"] and delay:
            time.sleep(min(int(delay.group(1)), 10))
        self._send(500, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
