#!/usr/bin/env python3
"""Order Tip for WooCommerce readme. Modes: vuln (1.5.4 package, readme says 1.5.3), patched (1.5.5), other, catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ORDERTIP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall":
            self._send(200, "<html><body>Order Tip for WooCommerce\nStable tag: 1.0.0</body></html>", "text/html")
        elif path == "/wp-content/plugins/order-tip-woo/readme.txt":
            name = "Another Tip Jar" if MODE == "other" else "Order Tip for WooCommerce"
            tag = "1.5.5" if MODE == "patched" else "1.5.3"
            self._send(200, "=== %s ===\nContributors: railmedia\nStable tag: %s\n" % (name, tag))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
