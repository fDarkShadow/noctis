#!/usr/bin/env python3
"""CVE-2024-40110: vuln, patched (login), noexec (PHP served as text), other. Simulates the upload only."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("POULTRY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    files = {}

    def do_GET(self):
        if self.path == "/farm/product.php" and MODE != "other":
            if MODE == "patched":
                return self._send(302, "", extra=[("Location", "../index.php")])
            return self._send(200, '<form method="post" enctype="multipart/form-data">'
                                   '<select name="category"></select><input name="price"><input type="file" name="productimage"></form>')
        prefix = "/farm/assets/img/productimages/"
        code = self.files.get(self.path[len(prefix):]) if self.path.startswith(prefix) else None
        if code is None:
            return self._send(404, "Not found")
        if MODE == "noexec":
            return self._send(200, code, "text/plain")
        m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)", code)
        if "@unlink(__FILE__)" in code:
            self.files.pop(self.path[len(prefix):], None)
        return self._send(200, "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else "")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        m = re.search(r'name="productimage"; filename="([^"/]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--noctisform', data, re.S)
        if self.path != "/farm/product.php" or MODE in ("patched", "other") or not m:
            return self._send(404, "Not found")
        self.files[m.group(1)] = m.group(2)
        return self._send(200, "Product added")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
