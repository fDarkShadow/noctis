#!/usr/bin/env python3
""""""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
import json
import re

from mocklib import serve

MODE = os.environ.get("PEQ_MODE", "patched")


def readme(title, version):
    return ("=== " + title + " ===\nContributors: noctis\nStable tag: " + version
            + "\n\n== Changelog ==\n\n= " + version + " =\n* Update\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/enquiry-quotation-for-woocommerce/README.txt":
            if MODE == "other":
                self._send(200, readme("Contact Form", "1.0"), "text/plain")
            else:
                title = "PiWeb Product Enquiry or product catalog for WooCommerce"
                self._send(200, readme(title, "2.2.34.44" if MODE == "patched" else "2.2.34.43"), "text/plain")
        elif query.get("rest_route") == ["/wc/store/v1/products"] and MODE != "other":
            self._send(200, "[]" if MODE == "noproduct" else '[{"id":16,"name":"Widget"}]', "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE == "other" \
                or form.get("action") != ["pi_update_products"]:
            self._send(400, "0")
            return
        products = {}
        for name, values in form.items():
            found = re.match(r"^products\[(.*)\]\[id\]$", name)
            if found and MODE == "vuln" and values == ["16"]:
                products[found.group(1)] = {"id": 16, "quantity": 1}
        self._send(200, json.dumps({"cart": "<tr></tr>", "pisol_products": products or []}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
