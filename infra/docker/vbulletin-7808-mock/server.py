#!/usr/bin/env python3
"""Mock for CVE-2015-7808 — vBulletin 5.1.4-5.1.9 decodeArguments object injection.

CYBER-SAFETY: nothing is unserialized or executed. In vuln mode the mock only checks
that the decoded `arguments` value is the vB_dB_Result gadget whose `free_result`
function is `phpinfo`, and then answers with a canned phpinfo-style page title.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("VBULLETIN_MODE", "patched") == "vuln"

GADGET = re.compile(
    r'^O:12:"vB_dB_Result":2:\{s:5:"\x00\*\x00db";O:\d+:"vB_Database(_MySQLi)?":1:'
    r'\{s:9:"functions";a:1:\{s:11:"free_result";s:7:"phpinfo";\}\}'
    r's:12:"\x00\*\x00recordset";i:1;\}$')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/ajax/api/hook/decodeArguments":
            raw = urllib.parse.parse_qs(url.query, keep_blank_values=True,
                                        encoding="latin-1").get("arguments", [""])[0]
            if VULN_MODE and GADGET.match(raw):
                self._send(200, "<!DOCTYPE html><html><head><title>phpinfo()</title></head>"
                                "<body><h1>PHP Version 5.6.0</h1></body></html>")
                return
            self._send(200, '{"errors":["invalid_data"]}', ct="application/json")
            return
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
