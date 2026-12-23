#!/usr/bin/env python3
"""FineCMS data2 API (CVE-2019-25784)."""
import os
import hashlib
import json
import re
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("FINECMS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != "/index.php" or query.get("m") != ["data2"]:
            return self._send(404, "Not Found")
        if VARIANT == "echo":
            return self._send(200, self.path)
        if not VULN:
            return self._send(200, "")
        # MOCK_VARIANT=oldkey: the key shipped up to early 5.0.9
        key = b"24b16fede9a67c9251d3e7c7161c83ac" if VARIANT == "oldkey" else b"CI3AD6A7AE4DAA82"
        if query.get("auth") != [hashlib.md5(key).hexdigest()]:
            return self._send(200, json.dumps({"msg": "bad auth", "code": 0}))
        m = re.search(r"sql='select md5\((\d+)\)'", query.get("param", [""])[0])
        rows = [{"md5(%s)" % m.group(1): hashlib.md5(m.group(1).encode()).hexdigest()}] if m else []
        self._send(200, json.dumps({"return": rows, "code": 1}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
