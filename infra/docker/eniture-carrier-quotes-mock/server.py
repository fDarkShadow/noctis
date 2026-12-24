#!/usr/bin/env python3
"""Mock of five Eniture shipping quote plugins (CVE-2024-13488 to 13491 and 13531) for noctis.

ENITURE_PLUGIN selects the plugin. ENITURE_MODE: vuln, many (warehouse table widened by other plugins),
readme (affected release, the query cannot be observed), patched, other (plugin absent).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# key: (slug, readme title, last affected, first fixed, AJAX action, column count)
PLUGINS = {
    "estes": ("ltl-freight-quotes-estes-edition", "LTL Freight Quotes - Estes Edition", "3.3.7", "3.3.8",
           "en_wd_edit_warehouse", 20),
    "odfl": ("ltl-freight-quotes-odfl-edition", "LTL Freight Quotes - Old Dominion Edition", "4.2.10", "4.2.11",
           "odfl_en_wd_edit_warehouse", 21),
    "xpo": ("ltl-freight-quotes-xpo-edition", "LTL Freight Quotes - XPO Edition", "4.3.7", "4.3.8",
           "xpo_en_wd_edit_warehouse", 21),
    "fedex": ("small-package-quotes-fedex-edition", "Small Package Quotes - For Customers of FedEx", "4.3.1", "4.3.2",
           "en_wd_edit_warehouse", 20),
    "shipengine": ("shipengine-shipping-quotes", "ShipEngine Shipping Quotes", "1.0.7", "1.0.8",
           "en_uvs_edit_shipping_rule", 7),
}

MODE = os.environ.get("ENITURE_MODE", "patched")
SLUG, TITLE, LAST, FIXED, ACTION, COLS = PLUGINS[os.environ.get("ENITURE_PLUGIN", "estes")]
if MODE == "many" and COLS > 7:
    COLS = 27
MARKER = r"1 AND 1=0 UNION SELECT %sCONCAT\(CHAR\(78,79,67,84,73,83\),(\d+)\*(\d+)\)(.*)$"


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
        if MODE != "other" and urlsplit(self.path).path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            version = FIXED if MODE == "patched" else LAST
            self._send(200, "\ufeff=== %s ===\r\nContributors: eniture\r\nStable tag: %s\r\n" % (TITLE, version))
            return
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" \
                or form.get("action") != [ACTION]:
            self._send(400, "0")
            return
        if MODE in ("patched", "readme"):
            self._send(200, '{"error":true,"message":"Unauthorized Access"}')
            return
        query = form.get("edit_id", [""])[0]
        if COLS == 7:  # shipping rule table, fixed layout
            m = re.match(MARKER % "1,", query)
            row = "false"
            if m and m.group(3) == ",3,CHAR(123,125),1,6,7":
                row = '{"id":"1","name":"NOCTIS%d","type":"3","settings":"{}","is_active":"1"}' % (
                    int(m.group(1)) * int(m.group(2)))
            self._send(200, '{"rule_data":%s,"product_tags_markup":""}' % row)
            return
        m = re.match(MARKER % "", query)
        if not m or m.group(3) != "".join(",%d" % i for i in range(2, COLS + 1)):
            self._send(200, "[]")  # column count mismatch: the query fails, no row
            return
        self._send(200, '[{"id":"NOCTIS%d","city":"2","state":"3"}]' % (int(m.group(1)) * int(m.group(2))))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
