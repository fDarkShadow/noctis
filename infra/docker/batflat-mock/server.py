#!/usr/bin/env python3
"""Batflat mock for CVE-2026-111559.
Modes (BATFLAT_MODE): vuln, patched (message shown as text), other (not Batflat).
BATFLAT_PREFIX serves the site under a sub-directory."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BATFLAT_MODE", "patched")
PREFIX = os.environ.get("BATFLAT_PREFIX", "")
PAGE = ('<html><head><meta name="generator" content="Batflat" /></head><body><form method="post">'
        '<input name="name"><textarea name="message"></textarea>'
        '<button name="send-email">Send</button></form></body></html>')
TAG = re.compile(r"\{\?=die\(header\(((?:chr\(\d+\)\.)+)\((\d+)\*(\d+)\)\)\.unlink\(__FILE__\)\)\?\}")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE != "other" and self.path == PREFIX + "/contact":
            return self._send(200, PAGE)
        return self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if MODE == "other" or self.path != PREFIX + "/contact":
            return self._send(404, "Not found")
        match = TAG.search(form.get("message", [""])[0])
        if MODE == "vuln" and match:
            line = "".join(chr(int(n)) for n in re.findall(r"chr\((\d+)\)", match.group(1)))
            line += str(int(match.group(2)) * int(match.group(3)))
            name, value = line.split(": ", 1)
            return self._send(200, "1", [(name, value)])
        return self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
