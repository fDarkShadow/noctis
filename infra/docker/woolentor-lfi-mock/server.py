#!/usr/bin/env python3
"""ShopLentor local file inclusion mock (CVE-2025-12493).
WOOLENTOR_MODE: vuln (3.2.5), patched (3.2.6), other (another plugin), catchall (returns OPML for any style)."""
import json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("WOOLENTOR_MODE", "patched")


NONCE = "a1b2c3d4e5"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>\n\t\tLiens pour Boutique\t\t</title>\n\t</head>\n\t<body>\n</body>\n</opml>\n'
GRID = '<div class="woolentor-product-item" data-product-id="12">Product</div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/woolentor-addons/readme.txt" and MODE != "other":
            version = "3.2.5" if MODE == "vuln" else "3.2.6"
            self._send(200, "=== ShopLentor - All-in-One WooCommerce Growth & Store Enhancement Plugin ===\nStable tag: %s\n" % version, "text/plain")
        elif path == "/" and MODE != "other":
            self._send(200, '<html><head><link href="/wp-content/plugins/woolentor-addons/assets/css/woolentor-widgets.css"></head><body>'
                            '<script>var woolentor_addons = {"woolentorajaxurl":"/wp-admin/admin-ajax.php","ajax_nonce":"%s"};</script></body></html>' % NONCE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self._body())
        if (urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE == "other"
                or form.get("action") != ["woolentor_load_more_products"]):
            self._send(400, "0")
            return
        if form.get("nonce") != [NONCE]:
            self._json(200, {"success": False, "data": {"message": "Security check failed"}})
            return
        style = json.loads(form.get("settings", ["{}"])[0]).get("style", "modern")
        html = GRID
        if MODE == "catchall":
            html = OPML
        elif MODE == "vuln" and "/" in style:
            html = OPML if style == "../../../../../wp-links-opml" else ""
        self._json(200, {"success": True, "data": {"html": html, "current_page": 1}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
