#!/usr/bin/env python3
"""Woocommerce Product Design mock (CVE-2024-50482, CVE-2024-50508, CVE-2024-50509).

WOO_PRODUCT_DESIGN_MODE: vuln or patched (upload refused). MOCK_PHP=off: stored files are served as text.
MOCK_OTHER=1: the readme belongs to another plugin. No PHP is executed: a stored file that
prints "NOCTIS".(a*b) answers with the result and is removed.
"""
import os
import re
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WOO_PRODUCT_DESIGN_MODE", "patched") == "vuln"
RUN_PHP = os.environ.get("MOCK_PHP", "on") != "off"
OTHER = os.environ.get("MOCK_OTHER") == "1"
FILES = {}
SLUG = "woo-product-design"
README = ('=== Plugin Name ===\nContributors: Chetan Khandla\nVersion: 1.0.1\n\nWoocommerce product design allows to customize product before add to cart.\n') if VULN else ('=== Plugin Name ===\nContributors: Chetan Khandla\nVersion: 1.0.2\n\nWoocommerce product design allows to customize product before add to cart.\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _raw(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _stored(self, path):
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);', content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, content[:code.start()] + "NOCTIS%d" % (int(code[1]) * int(code[2])))
        self._send(200, content, "text/plain")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            readme = "=== Another Plugin ===\nStable tag: 1.0\n" if OTHER else README
            return self._send(200, readme, "text/plain")
        self._stored(u.path)

    def do_POST(self):
        u = urlsplit(self.path)
        f = {k: v[0] for k, v in parse_qs(self._raw().decode("latin-1")).items()}
        if os.environ.get("MOCK_CATCHALL") == "1":
            return self._send(200, '{"status":"error","message":"File not found."}', "application/json")
        if VULN and u.path == "/wp-admin/admin-ajax.php" and f.get("action") == "pc_added_uploaded_image" and not any(k.startswith("file") for k in f):
            return self._send(200, "")
        if VULN and u.path == "/wp-admin/admin-ajax.php" and f.get("action") == "pc_remove_uploaded_image" and not any(k.startswith("file") for k in f):
            return self._send(200, '{"status":"error","message":"File not found."}', "application/json")
        if u.path != "/wp-admin/admin-ajax.php" or f.get("action") != "ajax_upload_image_base64" or f.get("type") != "share_image":
            return self._send(400, "0")
        mime, _, data = f.get("image", "")[5:].partition(",")
        ext = mime.split(";")[0].partition("/")[2]
        if not VULN and ext not in ("png", "jpg", "jpeg"):
            return self._send(200, '{"status":"error","message":"Invalid file type"}', "application/json")
        name = "1798319924-%d.%s" % (len(FILES) + 100, ext)
        path = "/wp-content/uploads/wcpc/images/share/" + name
        FILES[path] = base64.b64decode(data).decode("latin-1")
        url = ("http://wp.invalid" + path).replace("/", "\\/")
        self._send(200, '{"message":"Image Uploaded Successfully","url":"%s","status":"success"}' % url, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443
