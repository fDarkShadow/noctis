#!/usr/bin/env python3
"""Mock of the TimeTrax login and search pages (public report of CVE-2024-39250)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TIMETRAX_MODE", "patched")  # vuln, errors, patched, other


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True).get("q", [""])[0]
        if u.path == "/Login.aspx":
            title = "Another HR product" if MODE == "other" else "TimeTrax - Cloud HR Software"
            self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        elif u.path != "/search.aspx":
            self._send(404, "Not found")
        elif MODE == "vuln" and "CONVERT(" in q:
            self._send(500, "Conversion failed when converting the varchar value &#39;NOC4011&#39; to data type int.")
        elif MODE != "patched" and q.count("'") % 2:
            self._send(500, "Incorrect syntax near ''. Unclosed quotation mark after the character string ''.")
        else:
            self._send(200, "<html><body>No results</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
