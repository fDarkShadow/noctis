#!/usr/bin/env python3
"""Weidmueller CVE-2026-63586 mock: a Basic-auth web interface whose CGI puts the user name in a shell command.

No command is run: in vuln mode the mock only waits for the "sleep N" that the shell would have run.
WM_MODE=vuln|patched. WM_CONTEXT=sub (default: "$(...)" runs) or quote (single-quoted shell string).
WM_TARPIT=<seconds> delays every failed login by that long (a patched server that must stay clean).
"""
import base64
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("WM_MODE", "patched") == "vuln"
CONTEXT = os.environ.get("WM_CONTEXT", "sub")
TARPIT = float(os.environ.get("WM_TARPIT", "0"))
PATTERNS = {"sub": r"\$\(sleep (\d+)\)", "quote": r"';sleep (\d+);'"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        kind, _, value = (self.headers.get("Authorization") or "").partition(" ")
        if kind == "Basic":
            try:
                user = base64.b64decode(value).decode().split(":", 1)[0]
            except ValueError:
                user = ""
            match = re.search(PATTERNS[CONTEXT], user)
            if VULN and match:
                time.sleep(min(int(match.group(1)), 10))
            time.sleep(TARPIT)
        body = b"<html><title>401 Unauthorized</title></html>"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Router"')
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
