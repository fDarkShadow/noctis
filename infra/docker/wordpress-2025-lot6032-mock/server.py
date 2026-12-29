#!/usr/bin/env python3
"""vooPlayer voo_call mock (CVE-2025-22565): the AJAX action prints "act" inside a script block.

VOO_MODE: vuln (printed as received), patched (HTML-escaped) or echo (another application that
reflects the value without the vooPlayer reply prefix).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VOO_MODE", "patched")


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != "/wp-admin/admin-ajax.php" or query.get("action") != ["voo_call"]:
            self._send(404, "Not found", "text/plain")
            return
        act = query.get("act", [""])[0]
        if MODE == "echo":
            self._send(200, "You searched for " + act)
            return
        if MODE != "vuln":
            act = html.escape(act)
        self._send(200, "1" * 40 + "<script language='javascript'>window.parent.api_callback('" + act + "','0');</script>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
