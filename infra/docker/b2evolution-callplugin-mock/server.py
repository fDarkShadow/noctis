#!/usr/bin/env python3
"""b2evolution htsrv/call_plugin.php (CVE-2026-76834). Modes: vuln, patched, lenient (accepts any value), french (vulnerable, translated error page), other."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("B2EVO_MODE", "patched")
BAD = ("<html><head><title>Bad Request!</title></head><body><h1>Bad Request!</h1>"
       "<p>{}</p><p>Enable debugging to get additional information about this error.</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if MODE == "other" or self.path != "/blog/htsrv/call_plugin.php":
            return self._send(404, "Not found")
        params = form.get("params", [""])[0]
        # 7.2.5 only looks for an object after a string or a positive integer key.
        pattern = r'(s:\d+:"[^"]*"|i:-?\d+);O:' if MODE == "patched" else r'(s:\d+:"[^"]*"|i:\d+);O:'
        if MODE != "lenient" and (not params.startswith("a:") or re.search(pattern, params)):
            sentence = ("Les paramètres de votre requête ne sont pas valides." if MODE == "french"
                        else "The parameters of your request are invalid.")
            return self._send(400, BAD.format(sentence))
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
