#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DSP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "lighttpd/1.4.34"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}

    # MODE: vuln | patched (cookie ignored) | slow (every answer is slow) | other (no device page)
    def do_GET(self):
        if MODE == "slow":
            time.sleep(5)
        m = re.fullmatch(r"i=`sleep (\d+)`", self.headers.get("Cookie", ""))
        if m and MODE == "vuln":
            time.sleep(min(int(m.group(1)), 10))
        if self.path == "/mplist.txt" and MODE != "other":
            self._send(200, "SSID=dlink-AB12\nFW_VERSION=1.05b01\nHW_VERSION=A1\n", "text/plain")
        elif self.path == "/":
            self._send(200, "<html><body>DSP-W110</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
