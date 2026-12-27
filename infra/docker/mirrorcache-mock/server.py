#!/usr/bin/env python3
"""MirrorCache browse page mock (CVE-2024-49505).

MIRRORCACHE_MODE: vuln (REGEX/P echoed raw, as 1.064 does), patched (parameters only ever HTML-escaped; 1.107 writes them escaped inside an inline script),
other (an unrelated page that echoes the query raw).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MIRRORCACHE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/browse/":
            return self._send(404, "Not found")
        args = "".join(f"&{k}={v}" for k, v in parse_qsl(url.query) if k in ("REGEX", "P"))
        if MODE == "other":
            return self._send(200, f"<title>File index</title><p>No match for {args}</p>")
        if MODE != "vuln":
            args = html.escape(args)
        self._send(200, (
            "<!DOCTYPE html><html><head><title>MirrorCache Download</title></head><body>\n"
            f'<input type="hidden" id="browse_api_url" value="/download//?jsontable{args}"/>\n'
            '<a href="https://github.com/openSUSE/MirrorCache">Source code</a>\n'
            "</body></html>\n"
        ))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
