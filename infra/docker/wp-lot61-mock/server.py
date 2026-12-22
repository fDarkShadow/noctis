#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2026-49776, -39574, -52693, -52694 and -52703.

WP_PRODUCT selects the plugin, WP_MOCK_MODE (image default) the release:
vuln or patched. WP_MODE overrides it: "other" serves another plugin's readme,
"noapi" keeps the vulnerable version but offers no injectable endpoint.
"""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "gptranslate")
MODE = os.environ.get("WP_MODE") or os.environ.get("WP_MOCK_MODE", "patched")

# slug: (readme title, vulnerable version, fixed version)
PLUGINS = {
    "gptranslate": ("GPTranslate – Multilingual AI Translation", "2.32.6", "2.32.7"),
    "inpost-gallery": ("InPost Gallery", "2.1.4.6", "2.1.5"),
    "ecommerce-product-catalog": ("eCommerce Product Catalog Plugin for WordPress", "3.5.5", "3.5.6"),
    "woocommerce-digital-signature": ("WooCommerce Digital Signature", "2.0", "2.0.1"),
    "fastdup": ("FastDup - Fastest WordPress Migration & Duplicator", "2.7.2", "2.7.3"),
}
TITLE, VULN, FIXED = PLUGINS[PRODUCT]
KEY = "k3Jd9QmZ7pLxT2vBnR5yHcW8sEaF4gUo" * 2
NONCE = "dd43137ec4"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == f"/wp-content/plugins/{PRODUCT}/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else TITLE
            version = FIXED if MODE == "patched" else VULN
            self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n= {version} =\n")
        elif path == "/" and PRODUCT == "gptranslate" and MODE in ("vuln", "patched"):
            self._send(200, f'<script>var gptApiKey = "{KEY}";\nvar gptRestNonce = "{NONCE}";</script>', "text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if PRODUCT == "gptranslate" and url.query == "rest_route=/gptranslate/v1/request":
            self._gptranslate(raw)
        elif PRODUCT == "inpost-gallery" and url.path == "/wp-admin/admin-ajax.php":
            self._inpost(parse_qs(raw))
        else:
            self._send(404, "Not found")

    def _gptranslate(self, raw):
        if MODE not in ("vuln", "patched") or self.headers.get("X-GPTranslate-Key") != KEY:
            return self._send(403, '{"code":"rest_forbidden"}', "application/json")
        data = json.loads(raw)
        if data.get("task") != "syncTranslation" or self.headers.get("X-WP-Nonce") != NONCE:
            return self._send(403, '{"code":"rest_forbidden_nonce"}', "application/json")
        if MODE == "patched":
            return self._send(403, '{"code":"rest_forbidden_admin"}', "application/json")
        m = re.fullmatch(
            r"1, 1 FROM \(SELECT 1 AS id\) s WHERE SLEEP\((\d)\)=0 UNION SELECT id, translations",
            data.get("translation_type", ""),
        )
        if m:
            time.sleep(int(m.group(1)))
        self._send(200, '{"result":false}', "application/json")

    def _inpost(self, form):
        if MODE not in ("vuln", "patched") or form.get("action") != ["inpost_gallery_get_gallery"]:
            return self._send(400, "0")
        attrs = json.loads(base64.b64decode(form["popup_shortcode_attributes"][0]))
        expr = attrs["post_id"].replace("(", "[").replace(")", "]").replace("'", '"')
        slug = json.loads(expr)["slug"]
        # 2.1.5 runs the post type through sanitize_key(), which leaves no SQL syntax.
        if MODE == "vuln":
            m = re.fullmatch(r"x' UNION SELECT SLEEP\((\d)\)#", slug)
            if m:
                time.sleep(int(m.group(1)))
        self._send(200, '<div id="yoxview"></div>', "text/html")


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, Server)
