#!/usr/bin/env python3
# Mock for Smartshop CVE-2018-25341.
# SMARTSHOP_MODE: vuln | patched (id cast to int) | other (unrelated page echoing input).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SMARTSHOP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        value = parse_qs(url.query).get("id", [""])[0]
        if MODE == "other":
            self._send(200, "<p>" + value + "</p>")
            return
        if url.path != "/product.php":
            self._send(404, "Not Found")
            return
        out = ""
        hit = re.search(r"' UNION SELECT 1,CONCAT\(0x6e637473,(\d+)\*(\d+),0x65\),3,4,5,6-- -", value)
        if MODE == "vuln" and hit:
            out = "ncts%de" % (int(hit.group(1)) * int(hit.group(2)))
        # The application echoes the parameter, escaped or not.
        self._send(200, '<title>Smartshop</title><div class="container-fluid product-page"><h2>' + out + "</h2></div>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
