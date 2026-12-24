#!/usr/bin/env python3
"""Fireshare (CVE-2025-67728): interface script bundle and public upload.

MODE: vuln (1.2.30, file name reaches a shell) | patched (1.3.0, name sanitised). PUBLIC=off disables public uploads.
PRODUCT=other serves an unrelated site. VERSION overrides the release. Nothing is executed: the two commands the test sends are recognised.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
PUBLIC = os.environ.get("PUBLIC", "on") == "on"
OTHER = os.environ.get("PRODUCT") == "other"
VERSION = os.environ.get("VERSION") or ("1.2.30" if VULN else "1.3.0")
BUNDLE = "/static/js/main.5c204178.js"
PUBLISHED = {}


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
        if OTHER:
            if self.path == "/":
                return self._send(200, "<html><head><title>Another product</title></head></html>")
            return self._send(404, "Not found")
        if self.path == "/":
            return self._send(200, '<html><head><meta name="description" content="Self host your media and share '
                                   f'with unique links." /><script defer="defer" src="{BUNDLE}"></script></head></html>')
        if self.path == BUNDLE:
            return self._send(200, f'var e={{REACT_APP_VERSION:"{VERSION}",REACT_APP_NAME:"fireshare"}};',
                              "application/javascript")
        if self.path in PUBLISHED:
            return self._send(200, PUBLISHED[self.path], "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if OTHER or self.path != "/api/upload/public":
            return self._send(404, "Not found")
        if not PUBLIC:
            return self._send(401, "")
        name = re.search(r'filename="([^"]*)"', body)
        if not name:
            return self._send(400, "")
        if VULN:
            write = re.search(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)>(nct[0-9a-f]+\.txt)", name[1])
            if write:
                PUBLISHED["/_content/" + write[3]] = f"NOCTIS{int(write[1]) * int(write[2])}\n"
            remove = re.search(r";rm (nct[0-9a-f]+\.txt);", name[1])
            if remove:
                PUBLISHED.pop("/_content/" + remove[1], None)
        return self._send(201, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
