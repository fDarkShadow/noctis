#!/usr/bin/env python3
"""Mock of the unauthenticated read actions of five LTL Freight Quotes carrier editions.

LOT_PRODUCT picks the plugin. LOT_MODE: vuln, patched, version (vulnerable readme, action refused) or
other (this plugin absent, the action answered by another vulnerable plugin). The UNION SELECT is only
answered when it has as many columns as the table (LOT_COLUMNS overrides the fresh-install count).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

PRODUCTS = {
    "sefl": ("ltl-freight-quotes-sefl-edition", "LTL Freight Quotes - SEFL Edition", "3.2.4", "3.2.5", "en_wd_edit_dropship", "dropship_edit_id", 20),
    "fedex": ("ltl-freight-quotes-fedex-freight-edition", "LTL Freight Quotes - For Customers of FedEx Freight", "3.4.1", "3.4.2", "en_fedex_freight_edit_shipping_rule", "edit_id", 7),
    "rnl": ("ltl-freight-quotes-rl-edition", "LTL Freight Quotes - R+L Carriers Edition", "3.3.4", "3.3.5", "en_rnl_edit_shipping_rule", "edit_id", 7),
    "saia": ("ltl-freight-quotes-saia-edition", "LTL Freight Quotes - SAIA Edition", "2.2.10", "2.2.11", "saia_en_wd_edit_dropship", "dropship_edit_id", 21),
    "abf": ("ltl-freight-quotes-abf-freight-edition", "LTL Freight Quotes - ABF Freight Edition", "3.3.7", "3.3.8", "en_abf_edit_shipping_rule", "edit_id", 7),
}
SLUG, TITLE, BOUND, FIXED, ACTION, PARAM, COLS = PRODUCTS[os.environ.get("LOT_PRODUCT", "sefl")]
MODE = os.environ.get("LOT_MODE", os.environ.get("LOT_DEFAULT_MODE", "patched"))
COLS = int(os.environ.get("LOT_COLUMNS", COLS))
ITEM = r"CONCAT\(0x([0-9a-f]+),([0-9]+)\*([0-9]+)\)"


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

    def do_GET(self):
        if MODE != "other" and self.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            version = FIXED if MODE == "patched" else BOUND
            self._send(200, f"=== {TITLE} ===\nContributors: eniture\nStable tag: {version}\n\n== Description ==\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if self.path != "/wp-admin/admin-ajax.php" or form.get("action", [""])[0] != ACTION:
            self._send(400, "0")
            return
        if MODE in ("patched", "version"):
            self._send(200, '{"error":true,"message":"Unauthorized Access."}', "application/json")
            return
        value = form.get(PARAM, [""])[0]
        m = re.fullmatch(rf"999999999 UNION SELECT ({ITEM}(?:,{ITEM})*)", value)
        items = re.findall(ITEM, m.group(1)) if m else []
        row = None
        if len(items) == COLS:
            cells = [bytes.fromhex(h).decode() + str(int(a) * int(b)) for h, a, b in items]
            row = {("id" if i == 0 else f"c{i}"): v for i, v in enumerate(cells)}
        if COLS == 7 and ACTION.endswith("shipping_rule"):
            body = {"rule_data": row or False, "product_tags_markup": ""}
        else:
            body = [row] if row else []
        self._send(200, json.dumps(body, separators=(",", ":")), "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
