#!/usr/bin/env python3
"""WordPress MultiVendorX. Modes: vuln, vuln_empty, patched, open (settings readable too), other, catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MVX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        denied = '{"code":"woocommerce_rest_cannot_view","message":"Sorry, you cannot list resources.","data":{"status":401}}'
        if MODE == "catchall":
            return self._send(200, "[]")
        if url.path == "/" and MODE != "other":
            if route == "/multivendorx/v1":
                return self._send(200, '{"namespace":"multivendorx\\/v1","routes":{}}')
            if route == "/wc/v3/settings":
                return self._send(200, "[]") if MODE == "open" else self._send(401, denied)
            if route == "/wc/v3/orders":
                if MODE in ("vuln", "open"):
                    return self._send(200, '[{"id":101}]')
                if MODE == "vuln_empty":
                    return self._send(200, "[]")
                return self._send(401, denied)
        if url.path == "/wp-content/plugins/dc-woocommerce-multi-vendor/readme.txt":
            tag = "5.0.11" if MODE in ("patched", "open") else "5.0.10"
            name = "Another Marketplace" if MODE == "other" else "MultiVendorX - WooCommerce Multivendor Marketplace"
            return self._send(200, "=== " + name + " ===\nStable tag: " + tag + "\n", "text/plain")
        return self._send(404, '{"code":"rest_no_route","message":"No route was found."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
