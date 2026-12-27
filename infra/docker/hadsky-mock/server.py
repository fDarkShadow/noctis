#!/usr/bin/env python3
"""HadSky login handler (CVE-2024-30885). HADSKY_MODE: vuln, patched (referer HTML-encoded), json (reply typed
application/json), subdir (installed under /hadsky), echo (another application), other."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HADSKY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        prefix = "/hadsky" if MODE == "subdir" else ""
        if MODE == "other" or url.path != prefix + "/index.php" or query.get("c") != ["chklogin"]:
            return self._send(404, "Not found")
        referer = query.get("referer", [""])[0]
        if MODE == "echo":
            return self._send(200, '{"state":"no","msg":"login first","referer":"%s"}' % referer)
        if MODE == "patched":
            referer = html.escape(referer)
        msg = "\\u8bf7\\u586b\\u5165\\u6b63\\u786e\\u7684\\u767b\\u5f55\\u4fe1\\u606f"
        body = '{"state":"no","msg":"%s","referer":"%s"}' % (msg, referer)
        if MODE == "json":
            return self._send(200, body, "application/json")
        self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
