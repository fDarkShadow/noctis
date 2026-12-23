#!/usr/bin/env python3
"""PHPNuxBill radius.php. vuln runs SLEEP from username; patched binds it; slow is always slow; other is another product."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPNUXBILL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_POST(self):
        url = urlsplit(self.path)
        username = parse_qs(self._body()).get("username", [""])[0]
        if MODE == "other" or url.path != "/radius.php":
            self._send(404, "Not found", "text/plain")
            return
        if "action=authenticate" not in url.query:
            self._send(200, "")
            return
        if MODE == "slow" and "SLEEP" in username:  # every payload, controls too
            time.sleep(7)
        sleep = re.search(r"' OR \(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)a\)=0#$", username)
        if MODE == "vuln" and sleep:
            time.sleep(min(int(sleep.group(1)), 10))
        self._send(401, '{"control:Auth-Type":"Reject","reply:Reply-Message":"Login invalid......"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
