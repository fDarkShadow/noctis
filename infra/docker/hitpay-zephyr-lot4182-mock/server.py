#!/usr/bin/env python3
"""Wallet System, Product Designer, Event post, HitPay and Zephyr Project Manager mock
(CVE-2024-38699, 38726, 38735, 38747, 38761).

LOT4182_MODE: vuln or patched. LOT_PRODUCT: wallet, designer, eventpost, hitpay or zephyr.
LOT_VARIANT: subdir (WordPress under /blog), noproof (vulnerable release, nothing to observe),
other (no such plugin) or catchall (every address answers 200 with the same proof-like body).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT4182_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")
PREFIX = "/blog" if VARIANT == "subdir" else ""

# product: (slug, readme file, readme title line, vulnerable release, fixed release)
PLUGINS = {
    "wallet": ("wallet-system-for-woocommerce", "README.txt", "=== Wallet System for WooCommerce - Wallet ===",
               "2.5.13", "2.5.14"),
    "designer": ("product-designer", "readme.txt", "=== Product Designer ===", "1.0.33", "1.0.34"),
    "eventpost": ("event-post", "readme.txt", "# Event post", "5.9.5", "5.9.6"),
    "hitpay": ("hitpay-payment-gateway", "readme.txt", "=== HitPay Payment Gateway for WooCommerce ===",
               "4.1.3", "4.1.4"),
    "zephyr": ("zephyr-project-manager", "readme.txt", "=== Zephyr Project Manager ===", "3.3.99", "3.3.100"),
}
PDF = "%PDF-1.7\n1 0 obj<<>>endobj\n"
LOG = "\n2024-07-01 10:00:00: Webhook Triggers\n2024-07-01 10:00:00: Post Data:\n"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<!-- generator="WordPress/6.5.5" -->\n<body>\n</body>\n</opml>\n'
CSV = 'ID,"Parent ID","Created By",Project,Assignee,Name\n1,-1,1,1,1,noctis\n'
CATCHALL = {"wallet": PDF, "designer": '{"status":"success"}', "eventpost": OPML, "hitpay": LOG, "zephyr": CSV}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlsplit(self.path)
        slug, readme, title, old, new = PLUGINS[PRODUCT]
        readme_path = f"{PREFIX}/wp-content/plugins/{slug}/{readme}"
        if url.path == readme_path and VARIANT != "other":
            return self._send(200, f"{title}\nStable tag: {old if VULN else new}\n")
        if VARIANT == "catchall":
            return self._send(200, CATCHALL[PRODUCT])
        if VARIANT == "other" or not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = unquote(url.path[len(PREFIX):])
        open_ = VULN and VARIANT != "noproof"
        if path == "/wp-admin/admin-ajax.php":
            query = parse_qs(url.query)
            action = form.get("action", query.get("action", [""]))[0]
            if PRODUCT == "designer" and action == "product_designer_ajax_delete_attach_id":
                if VARIANT == "noproof":
                    return self._send(403, "Forbidden")
                return self._send(200, '{"status":"success"}' if VULN else "[]")
            if PRODUCT == "eventpost" and action == "EventPostExport":
                if VARIANT == "noproof":
                    return self._send(403, "Forbidden")
                if not VULN:
                    return self._send(200, "Invalid request.")
                if query.get("format", [""])[0] == "../../../../../wp-links-opml":
                    return self._send(200, OPML, "text/xml")
                return self._send(200, "")
            return self._send(400, "0")
        files = {
            "wallet": {"/wp-content/uploads/transaction_pdf/transaction.pdf": PDF},
            "hitpay": {"/wp-content/plugins/hitpay-payment-gateway/debug.log": LOG},
            "zephyr": {"/wp-content/uploads/zephyr-project-manager/temp/ZPM Tasks.csv": CSV},
        }.get(PRODUCT, {})
        if open_ and path in files:
            return self._send(200, files[path])
        return self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
