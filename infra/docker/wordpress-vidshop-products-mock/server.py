#!/usr/bin/env python3
"""WordPress with VidShop for WooCommerce: 1.10.0 (vuln) serves any product id through a video, later releases do not."""
import json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

VULN = os.environ.get("MOCK_VERSION_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = os.environ.get("WP_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "catchall":
            return self._send(200, '{"id":"12","title":"x","price_html":""}')
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/vidshop-for-woocommerce/readme.txt":
            name = "Another plugin" if MODE == "other_product" else "VidShop \u2013 Shoppable Videos for WooCommerce"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "1.10.0" if VULN else "1.10.1"), "text/plain")
        if route == "/vsfw/v1/videos":
            videos = [] if MODE == "no_proof" else [{"id": 1, "status": "published", "products": [{"id": 11, "title": "Tagged"}]}]
            return self._send(200, {"data": videos, "pagination": {"total": len(videos)}})
        if route == "/wc/store/v1/products":
            return self._send(200, [{"id": i, "name": n, "slug": n.lower(), "parent": 0, "categories": [{"id": 15, "name": "Cat", "slug": "cat", "link": "x"}]} for i, n in ((11, "Tagged"), (12, "Untagged"))])
        m = re.match(r"^/vsfw/v1/products/([0-9]+)$", route)
        if m and query.get("video_id") == ["1"]:
            pid = int(m.group(1))
            if pid == 11 or (VULN and pid in (12, 13)):
                return self._send(200, {"id": str(pid), "title": "Product", "price_html": "<span>10</span>"})
            return self._send(404, {"code": "product_not_found"})
        return self._send(404, {"code": "rest_no_route"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
