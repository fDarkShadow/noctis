#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("BCCF_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(parts.query).items()}
        if parts.path != PREFIX + "/wp-admin/admin-ajax.php" or MODE == "other" or q.get("dex_bccf_calendar_load2") != "list":
            return self._send(404, "Not found")
        if MODE == "slow":
            time.sleep(4.5)
        found = re.search(r"SLEEP\((\d+)\)", q.get("id", ""))
        if MODE == "vuln" and found:
            time.sleep(min(int(found.group(1)), 10))
        self._send(200, '{"events":[],"isSuccess":true,"msg":""}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
