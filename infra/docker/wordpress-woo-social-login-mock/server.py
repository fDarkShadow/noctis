#!/usr/bin/env python3
"""WordPress home page enqueuing the WooCommerce Social Login assets (version tests)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("WOOSLG_VERSION") or (
    "2.8.7" if os.environ.get("WOOSLG_MODE", "patched") == "vuln" else "2.8.8")
VARIANT = os.environ.get("MOCK_VARIANT", "")
BASE = "/wp-content/plugins/woo-social-login/includes/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if VARIANT == "other":
            assets = f"/wp-content/plugins/social-login/includes/css/style-public.css?ver={VERSION}"
            links = [assets]
        elif VARIANT == "libraries":
            links = [BASE + "css/select2.min.css?ver=2.8.7", BASE + "js/sdk/google/api_client.js?ver=1.1.0"]
        else:
            links = [BASE + "js/sdk/google/api_client.js?ver=1.1.0", BASE + f"css/style-public.css?ver={VERSION}"]
        body = "<html>" + "".join(f"<link rel='stylesheet' href='{u}' />" for u in links) + "</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
