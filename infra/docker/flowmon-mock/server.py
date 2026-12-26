#!/usr/bin/env python3
"""Progress Flowmon mock: login page version and the PDF service (CVE-2024-2389).

FLOWMON_MODE=vuln runs a `$(curl ... URL)` found in pluginPath by fetching URL,
FLOWMON_MODE=patched escapes it. FLOWMON_VERSION sets the advertised release.
FLOWMON_MODE=noexec keeps the vulnerable version but never runs anything.
FLOWMON_MODE=other is an unrelated web application.
"""
import os
import re
import ssl
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FLOWMON_MODE", "patched")
VERSION = os.environ.get("FLOWMON_VERSION", "12.03.02" if MODE != "patched" else "12.03.05")
TITLE = "Acme Intranet" if MODE == "other" else "Flowmon Web Interface"

PAGE = f"""<!DOCTYPE html>
<html><head><title>{TITLE}</title>
<link rel="shortcut icon" href="/favicon.ico?v={VERSION}">
</head><body><form method="post" action="/homepage/auth/login">
<input name="username"><input type="password" name="password"></form></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/homepage/auth/login":
            self._send(200, PAGE)
        elif url.path == "/service.pdfs/confluence" and MODE != "other":
            plugin = parse_qs(url.query).get("pluginPath", [""])[0]
            m = re.fullmatch(r"\$\(curl [^)]*?(https?://\S+)\)", plugin)
            if MODE == "vuln" and m:
                try:
                    ctx = ssl._create_unverified_context()
                    urllib.request.urlopen(m.group(1), timeout=10, context=ctx).read()
                except OSError:
                    pass
            self._send(500, "PDF generation failed")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
