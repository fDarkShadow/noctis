#!/usr/bin/env python3
"""Five WooCommerce / WordPress plugins exposing files: readme, export file and directory listings.
WOE_MODE: vuln, patched, version (affected readme, no file exposed), catchall (every .csv path is served),
other (readme of another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCT = os.environ.get("WOE_PRODUCT", "export")
MODE = os.environ.get("WOE_MODE", "patched")

# product -> (slug, readme title, affected version, fixed version)
PLUGINS = {
    "click": ("1-click-migration", "1 Click WordPress Migration Plugin - 100% FREE for a limited time", "2.2", "2.3"),
    "export": ("order-export-and-more-for-woocommerce", "\ufeff=== Order Export for WooCommerce", "3.24", "3.25"),
    "attach": ("order-attachments-for-woocommerce", "Order Attachments for WooCommerce", "2.5.1", "2.5.2"),
    "invoice": ("woocommerce-delivery-notes", "Print Invoice & Delivery Notes for WooCommerce", "5.4.1", "5.5.0"),
    "refund": ("woo-refund-and-exchange-lite", "Return Refund and Exchange For WooCommerce", "4.4.5", "4.4.6"),
}
LISTINGS = {
    "invoice": ("/wp-content/uploads/wcdn/invoice/", ["wcdn_15_invoice.pdf", "wcdn_16_invoice.pdf"]),
    "refund": ("/wp-content/attachment/", ["15-proof.png"]),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        slug, title, affected, fixed = PLUGINS[PRODUCT]
        if self.path == f"/wp-content/plugins/{slug}/readme.txt":
            version = fixed if MODE == "patched" else affected
            head = title if "===" in title else f"=== {title}"
            if MODE == "other":
                head = "=== Another Plugin"
            return self._send(200, f"{head} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Release.\n",
                              "text/plain")
        if PRODUCT == "export" and self.path.endswith(".csv") and self.path.startswith("/wp-content/uploads/"):
            if MODE == "catchall" or (MODE == "vuln" and self.path == "/wp-content/uploads/export_pro_order_export.csv"):
                return self._send(200, "Order ID\n", "text/csv")
        if PRODUCT in LISTINGS and self.path == LISTINGS[PRODUCT][0] and MODE == "vuln":
            path, names = LISTINGS[PRODUCT]
            rows = "".join(f'<tr><td><a href="{n}">{n}</a></td></tr>\n' for n in names)
            return self._send(200, f"<html><head>\n <title>Index of {path.rstrip('/')}</title>\n </head><body>\n"
                                   f"<table>\n{rows}</table></body></html>")
        return self._send(404, "Not found")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
