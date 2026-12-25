#!/usr/bin/env python3
"""Spree search code-execution mock (CVE-2011-10019 and CVE-2011-10026). No code is run: a `sleep(N)`
argument is emulated by waiting N seconds (at most 11).

SPREE_MODE:
  vuln     storefront search[send] and API search[instance_eval] both "run" the code
  patched  both are refused at once
  slow     honeypot: every search request waits 5 s whatever its code
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SPREE_MODE", "patched")
HOME = ('<html><head><title>Spree Demo Site</title></head><body>'
        'Powered by <a href="http://spreecommerce.com/">Spree</a></body></html>')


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

    def _run(self, code):
        m = re.match(r"^sleep\(([0-9.]+)\)", code)
        if MODE == "slow":
            time.sleep(5)
        elif MODE == "vuln" and m:
            time.sleep(min(float(m.group(1)), 11))

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        send = query.get("search[send][]", [])
        if url.path == "/" and not query:
            return self._send(200, HOME)
        if url.path == "/" and len(send) == 2 and send[0] == "eval":
            self._run(send[1])
            return self._send(200 if MODE == "vuln" else 500, HOME)
        if url.path == "/api/orders.json" and "search[instance_eval]" in query:
            if not self.headers.get("Authorization"):
                return self._send(401, "Access Denied")
            self._run(query["search[instance_eval]"][0])
            return self._send(500, "We're sorry, but something went wrong.")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
