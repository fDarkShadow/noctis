#!/usr/bin/env python3
"""StoreKeeper for WooCommerce image upload mock (CVE-2025-47687, CVE-2025-48148).

SK_MODE=vuln keeps any file that starts like a PNG under its own name, as 14.4.4 does; patched also checks the
extension, as 14.4.5 does. SK_PHP=off serves files without running them. No PHP is executed.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SK_MODE", "patched") == "vuln"
RUN_PHP = os.environ.get("SK_PHP", "on") != "off"
NONCE = "0fd5d8324e"
FILES = {}
HOME = (
    '<html><body><script src="/wp-content/plugins/storekeeper-for-woocommerce/resources/js/upload-image.js"></script>'
    '<script id="image-upload-script-js-extra">var ajax_object = {"ajax_url":"\\/wp-admin\\/admin-ajax.php",'
    '"nonce":"' + NONCE + '","translations":{}};</script></body></html>'
)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self._send(200, HOME)
        elif url.path in FILES:
            self._run(url.path, url.query)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        parts = self._form()
        name, data = parts.get("file", (None, b""))
        if "action=upload_product_image" not in self.path or parts.get("nonce", (None, b""))[1] != NONCE.encode() or not name:
            self._send(400, "0")
        elif not data.startswith(b"\x89PNG") or (not VULN and not name.lower().endswith((".png", ".jpg", ".jpeg"))):
            self._send(200, '{"success":false,"data":{"message":"Invalid file type. Please upload a valid image."}}', "application/json")
        else:
            FILES["/wp-content/uploads/2025/05/" + name] = data
            url = "\\/wp-content\\/uploads\\/2025\\/05\\/" + name
            self._send(200, '{"success":true,"data":{"url":"' + url + '"}}', "application/json")

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode("latin-1") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        """Parts of a multipart body as {field: (filename, bytes)}."""
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        m = re.search(r"boundary=([^;]+)", self.headers.get("Content-Type", ""))
        parts = {}
        if not m:
            return parts
        for part in raw.split(b"--" + m[1].encode())[1:-1]:
            head, _, body = part[2:-2].partition(b"\r\n\r\n")
            field = re.search(rb'name="([^"]*)"', head)
            name = re.search(rb'filename="([^"]*)"', head)
            if field:
                parts[field[1].decode()] = (name[1].decode() if name else None, body)
        return parts

    def _run(self, path, query):
        """Answer for a stored PHP file: the product it prints, then it is gone."""
        content = FILES[path]
        if RUN_PHP and b"'NOCTIS'.((int)$_GET['a']*(int)$_GET['b']).'END'" in content and b"@unlink(__FILE__)" in content:
            del FILES[path]
            q = parse_qs(query)
            product = int(q["a"][0]) * int(q["b"][0])
            self._send(200, content[: content.index(b"<?php")] + f"NOCTIS{product}END".encode())
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
