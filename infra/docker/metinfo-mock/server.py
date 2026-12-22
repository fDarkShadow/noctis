#!/usr/bin/env python3
"""MetInfo CMS weixin doapi mock. Modes: vuln (cache write then include),
noplugin (no cache/weixin directory: nothing runs, version still 8.0),
echo (reflects the request body, unaffected version), patched (input escaped, fixed version)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("METINFO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    stored = None

    def do_GET(self):
        version = "7.8" if MODE in ("patched", "echo") else "8.0"
        self._send(200, '<html><head><meta name="generator" content="MetInfo V%s" data-variable="/"></head></html>' % version, "text/html")

    def do_POST(self):
        if "c=weixin&a=doapi" not in self.path:
            return self._send(404, "Not found")
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, "success " + body)
        if MODE == "vuln":
            key = re.search(r"<EventKey>adminlogin&#x26;([^<]*)</EventKey>", body)
            if key and key.group(1) == "../config/tables":
                user = re.search(r"<FromUserName>(.*)</FromUserName>", body)
                Handler.stored = user.group(1) if user else None
            elif key and key.group(1) == "Array" and Handler.stored:
                m = re.match(r"\{\$\{die\(chr\(78\)\.chr\(67\)\.\((\d+)\+(\d+)\)\.unlink\(__FILE__\)\)\}\}$", Handler.stored)
                Handler.stored = None
                if m:
                    return self._send(200, "NC%d1" % (int(m.group(1)) + int(m.group(2))))
        return self._send(200, "success")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
