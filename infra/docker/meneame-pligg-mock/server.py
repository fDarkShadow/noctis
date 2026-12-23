#!/usr/bin/env python3
"""Meneame English Pligg front page search.

MENEAME_MODE is vuln / patched / other (a site printing back whatever it is asked).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MENEAME_MODE", "patched")
PREFIX = os.environ.get("MENEAME_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if PREFIX:
            if not self.path.startswith(PREFIX + "/"):
                return self._send(404, "Not Found")
            self.path = self.path[len(PREFIX):]
        url = urlsplit(self.path)
        term = parse_qs(url.query).get("search", [""])[0]
        if MODE == "other":
            return self._send(200, unquote(self.path))
        if url.path != "/index.php":
            return self._send(404, "Not Found")
        hit = re.search(r"'\) OR \(SELECT 1 FROM \(SELECT EXTRACTVALUE\(1,CONCAT\(0x7e,0x4e4f43544953,(\d+)\+(\d+)\)\)\)x\)-- ", term)
        if MODE == "vuln" and hit:
            total = int(hit.group(1)) + int(hit.group(2))
            return self._send(200, f"<b>SQL/DB Error --</b> [XPATH syntax error: '~NOCTIS{total}']")
        return self._send(200, "<title>Pligg Beta 8</title><p>No results</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
