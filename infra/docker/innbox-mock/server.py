#!/usr/bin/env python3
"""Iskratel Innbox /login.xgi (CVE-2026-105110). INNBOX_MODE: vuln (runs wget and sleep from CLI), patched (ignores CLI), slow (every reply is slow), sync_only (no outbound access: only sleep works)."""
import os
import re
import time
import urllib.request
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("INNBOX_MODE", "patched")
PREFIX = "exec,>,/dev/null,2>&1;"

def fetch(url):
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Wget"})
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10)
    except (OSError, ValueError):
        pass



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/login.xgi":
            return self._send(404, "Not found")
        cli = parse_qs(url.query).get("CLI", [""])[0]
        if MODE == "slow":
            time.sleep(8)
        if MODE in ("vuln", "sync_only") and cli.startswith(PREFIX):
            command = cli[len(PREFIX):]
            wait = re.fullmatch(r"sleep (\d+)", command)
            call = re.fullmatch(r"wget -T 5 -q -O /dev/null (http://\S+)", command)
            if wait:
                time.sleep(min(int(wait.group(1)), 10))
            if call and MODE == "vuln":
                fetch(call.group(1))
        self._send(200, "<html><head><title>Login</title></head><body></body></html>")

if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
