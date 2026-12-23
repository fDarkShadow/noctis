#!/usr/bin/env python3
"""Azon Dominator fetch_products.php (CVE-2024-58402). AZON_MODE: vuln (the condition reaches the
query), patched (cid cast to an integer) or echo (a page that reflects the body and always lists)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("AZON_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path != "/fetch_products.php":
            return self._send(404, "Not found")
        cid = parse_qs(body).get("cid", [""])[0]
        products = '<div class="item" data-id="4"><form action="save_lists.php">name</form></div>'
        if MODE == "echo":
            return self._send(200, products + body)
        found = re.fullmatch(r"1\) AND (\d+)=(\d+)\+(\d+) AND \(5267=5267", cid)
        if MODE == "vuln" and found:
            true = int(found.group(1)) == int(found.group(2)) + int(found.group(3))
            return self._send(200, products if true else "<h3>No Data Found</h3>")
        self._send(200, products if cid.startswith("1") else "<h3>No Data Found</h3>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
