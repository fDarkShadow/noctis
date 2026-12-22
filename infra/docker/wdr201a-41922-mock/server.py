#!/usr/bin/env python3
"""WDR201A CGI stand-in: wireless.cgi (CVE-2026-41922), internet.cgi (41923), makeRequest.cgi (41924).

WDR_MODE: vuln | patched (values are rejected) | echo (reflects the body) | tarpit (every POST is slow)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("WDR_MODE", "patched")
DELAY = re.compile(r"\$\(sleep (\d+)\)\$\{N\?\}")
ECHO = re.compile(r";echo NOCTIS\$\(\((\d+)\*(\d+)\)\);")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("latin-1")
        if self.path == "/cgi-bin/makeRequest.cgi":
            tokens = raw.split("&")
            value = tokens[1][:31] if len(tokens) > 1 and tokens[0] == "set_time" else ""
        else:
            fields = dict(p.split("=", 1) for p in raw.split("&") if "=" in p)
            fields = {k: unquote_plus(v) for k, v in fields.items()}
            if self.path == "/cgi-bin/wireless.cgi" and fields.get("page") == "WPS":
                value = fields.get("PIN", "")
            elif self.path == "/cgi-bin/internet.cgi" and fields.get("page") == "addrouting":
                value = fields.get("gateway", "")
            else:
                return self._send(404, "Not Found")
        if MODE == "echo":
            return self._send(200, "Invalid request: " + raw)
        if MODE == "tarpit":
            time.sleep(6)
        if MODE == "vuln":
            delay = DELAY.fullmatch(value)
            if delay:
                time.sleep(min(int(delay.group(1)), 8))
            product = ECHO.search(value)
            if product:
                total = int(product.group(1)) * int(product.group(2))
                return self._send(200, "Add routing failed: NOCTIS%d\n" % total)
        if self.path == "/cgi-bin/internet.cgi":
            return self._send(200, "Add routing failed: invalid gateway")
        return self._send(200, "done")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
