#!/usr/bin/env python3
"""WordPress mock for the lot 6431 active tests (CVE-2025-60181 and CVE-2025-63024)."""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("LOT6431_MODE", "patched") == "vuln"
RSS = "/wp-content/plugins/external-rss-reader/readme.txt"
ODD = "/wp-content/plugins/order-delivery-date-for-woocommerce/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == RSS:
            self._send(200, "=== Silencesoft RSS Reader ===\nStable tag: %s\n" % ("0.6" if VULN_MODE else "0.7"))
        elif self.path == ODD:
            v = "4.3.1" if VULN_MODE else "4.3.2"
            self._send(200, "=== Order Delivery Date for WooCommerce ===\nStable tag: %s\n" % v)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if self.path == "/wp-admin/admin-post.php":
            wanted = {"page": "order_delivery_date_lite", "tab": "general_settings",
                      "section": "block_time_slot_settings", "action": "orddd_delete"}
            headers = {}
            if VULN_MODE and form == wanted:
                headers["Location"] = ("http://%s/wp-admin/admin.php?page=order_delivery_date_lite"
                                       "&action=general_settings&section=block_time_slot_settings" % self.headers.get("Host"))
            self._send(400, "", headers)
        elif self.path == "/":
            url = form.get("sil_rss_opml_url", "")
            if VULN_MODE and form.get("action_opml") and url.startswith("http://"):
                try:
                    urllib.request.urlopen(url, timeout=5).read()
                except OSError:
                    pass
                self._send(200, "Mismatched tag6")
            else:
                self._send(200, "<html><body>Just another WordPress site</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
