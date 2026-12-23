#!/usr/bin/env python3
"""WordPress mock for the Printcart, Form Maker, Walletdoc, File Upload to Order and Fast Courier checks.

MOCK_PRODUCT picks the plugin; MOCK_VARIANT: "" | other | echo | slow | error (negative controls).
"""
import base64
import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPLOT207_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "printcart")
VARIANT = os.environ.get("MOCK_VARIANT", "")

READMES = {
    "printcart": ("printcart-integration", "Printcart Store - Web to Print Product Designer for WooCommerce", "2.9.1", "2.9.2"),
    "formmaker": ("form-maker", "Form Maker by 10Web - Mobile-Friendly Drag & Drop Contact Form Builder", "1.15.48", "1.15.49"),
    "upload": ("file-upload-to-order", "File Upload to Order", "1.1.3", "1.1.4"),
    "walletdoc": ("wc-walletdoc-payment-gateway", "Walletdoc Payment Gateway for WooCommerce", "1.8.4", "1.8.5"),
    "fastcourier": ("fast-courier-shipping-freight", "Fast Courier - Shipping & Freight", "5.2.3", "5.2.4"),
}
FILES = {}
TOKEN_ERROR = '{"error": {"code": 401, "message": "Invalid Credentials", "status": "UNAUTHENTICATED"}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        slug, title, vuln_ver, fixed_ver = READMES[PRODUCT]
        if VARIANT == "other":
            slug, title = "akismet", "Akismet Anti-spam"
        if parts.path == f"/wp-content/plugins/{slug}/readme.txt":
            ver = vuln_ver if VULN else fixed_ver
            self._send(200, f"=== {title} ===\nStable tag: {ver}\n\n== Changelog ==\n= {ver} =\n* Update\n", "text/plain")
        elif PRODUCT == "printcart" and parts.query == "action=nbd_check_use_logged_in":
            self._send(200, json.dumps({"is_login": 0, "nonce": "0123456789"}))
        elif parts.path in FILES:
            self._send(200, FILES[parts.path], "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        parts = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if VARIANT == "echo":
            self._send(200, body, "text/plain")
        elif PRODUCT == "printcart" and parts.path == "/wp-admin/admin-ajax.php":
            self.printcart(body)
        elif PRODUCT == "walletdoc" and parts.query == "wc-api=walletdoc":
            self.walletdoc(body)
        elif PRODUCT == "fastcourier" and parts.query == "rest_route=/fastcourier/order-status-update":
            self.fastcourier(body)
        else:
            self._send(404, "Not found", "text/plain")

    def printcart(self, body):
        form = {k: v[0] for k, v in parse_qs(body).items()}
        if form.get("action") != "nbdesigner_copy_image_from_url" or form.get("nonce") != "0123456789":
            self._send(400, "0", "text/plain")
        elif not VULN:
            self._send(200, json.dumps({"flag": 0, "src": ""}))
        else:
            name = os.path.basename(form.get("gapi[name]", ""))
            path = f"/wp-content/uploads/nbdesigner/temp/2026/12/23/1798001441b069b341_{name}"
            FILES[path] = TOKEN_ERROR
            src = f"http://{self.headers.get('Host')}{path}".replace("/", "\\/")
            self._send(200, '{"flag":1,"src":"%s"}' % src)

    def walletdoc(self, body):
        sig = base64.b64encode(hmac.new(b"", ("1" + body).encode(), hashlib.sha256).digest()).decode()
        if not VULN or self.headers.get("Walletdoc-Signature") != f"t=1,s={sig}":
            self._send(401, "", "text/html")
            return
        ident = json.loads(body)[0]["payment_method"]["id"]
        m = re.search(r"' OR EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+)\)\)-- $", ident)
        if m:
            self._send(200, f"XPATH syntax error: '~{int(m[1]) * int(m[2])}'", "text/html")
        else:
            self._send(200, "", "text/html")

    def fastcourier(self, body):
        if VARIANT == "slow":
            time.sleep(5)
        if VARIANT in ("slow", "error"):
            self._send(500, '{"code":"internal_server_error"}')
        elif not VULN:
            self._send(401, '{"code":"rest_forbidden"}')
        else:
            m = re.search(r"SLEEP\((\d+)\)", body)
            if m:
                time.sleep(min(int(m[1]), 10))
            self._send(500, '{"code":"internal_server_error"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
