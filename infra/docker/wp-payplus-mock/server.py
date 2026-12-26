#!/usr/bin/env python3
"""PayPlus Payment Gateway mock (CVE-2024-6205).

vuln: 6.6.8, the callback sleeps when more_info carries SLEEP(n). patched: 6.6.9, no delay.
filtered: 6.6.8 readme but the delay never happens (a filtering proxy). slow: every callback takes 6 s.
other: the readme of another plugin, and a callback that would sleep."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PAYPLUS_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)

    def _route(self):
        parts = urlsplit(self.path)
        if not parts.path.startswith(PREFIX):
            return None, {}
        return parts.path[len(PREFIX):] or "/", parse_qs(parts.query, keep_blank_values=True)

    def do_GET(self):
        path, q = self._route()
        if path == "/wp-content/plugins/payplus-payment-gateway/readme.txt":
            title = "Some Other Gateway" if MODE == "other" else "PayPlus Payment Gateway"
            return self._send(200, readme(title, "6.6.9" if MODE == "patched" else "6.6.8"), "text/plain")
        if path == "/" and q.get("wc-api") == ["payplus_gateway"]:
            sleep = re.search(r"SLEEP\((\d+)\)", q.get("more_info", [""])[0])
            if MODE == "slow":
                time.sleep(6)
            elif sleep and MODE in ("vuln", "other", "patched"):
                if MODE != "patched":
                    time.sleep(min(int(sleep.group(1)), 10))
            return self._send(302, "", extra=[("Location", "/checkout/order-received/")])
        return self._send(404, "Not found")


def readme(title, version):
    return ("\ufeff=== " + title + " ===\nContributors: noctis\nStable tag: " + version +
            "\n\n== Changelog ==\n\n= " + version + " =\n* Release.\n")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
