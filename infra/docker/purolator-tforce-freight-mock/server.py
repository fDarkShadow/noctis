#!/usr/bin/env python3
"""WordPress mock for the Eniture freight plugins (CVE-2024-13474 to 13478).

ENITURE_MODE: vuln | patched | noproof (affected versions, probes unanswered) | other (other plugins).
ENITURE_SIBLING: set to widen the shared warehouse table, as an updated sibling plugin does.
ENITURE_BASE: directory WordPress lives in ("" or "/wordpress"); nothing answers outside it.
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("ENITURE_MODE", "patched")
OLD = MODE in ("vuln", "noproof")
BASE = os.environ.get("ENITURE_BASE", "")

# slug: (readme title, affected version announced, fixed version)
PLUGINS = {
    "ltl-freight-quotes-purolator-freight-edition": ("LTL Freight Quotes - Purolator Edition", "2.2.3", "2.2.4"),
    "small-package-quotes-ups-edition": ("Small Package Quotes - UPS Edition", "4.5.16", "4.5.17"),
    "ltl-freight-quotes-globaltranz-edition": ("LTL Freight Quotes \u2013 GlobalTranz Edition", "2.3.11", "2.3.12"),
    "ltl-freight-quotes-unishippers-edition": ("LTL Freight Quotes - Unishippers Edition", "2.5.8", "2.5.9"),
    # the real 3.6.4 package still announces 3.6.3
    "ltl-freight-quotes-ups-edition": ("LTL Freight Quotes - TForce Edition", "3.6.3", "3.6.5"),
}

# Warehouse table columns selected by the Purolator plugin, and the whole table (TForce, SELECT *).
PUROLATOR_COLS = ("id city state zip country enable_store_pickup fee_local_delivery suppress_local_delivery miles_store_pickup "
                  "match_postal_store_pickup checkout_desc_store_pickup enable_local_delivery miles_local_delivery "
                  "match_postal_local_delivery checkout_desc_local_delivery origin_markup").split()
TABLE_COLS = ("id city state zip country location nickname enable_store_pickup miles_store_pickup match_postal_store_pickup "
              "checkout_desc_store_pickup enable_local_delivery miles_local_delivery match_postal_local_delivery "
              "checkout_desc_local_delivery fee_local_delivery suppress_local_delivery origin_markup address phone_instore").split()
# A newer sibling Eniture plugin adds three columns to the shared warehouse table.
if os.environ.get("ENITURE_SIBLING"):
    TABLE_COLS += "enable_residential_pickup_parcel enable_residential_pickup enable_liftgate_pickup".split()
RULE_COLS = "id name type settings is_active created_at updated_at".split()

UNION = re.compile(r"^999999999 AND 1=0 UNION SELECT (.+)$")
CELL = r"CONCAT\(CHAR\(78,79,67,84,73,83\),(\d+)\*(\d+)\)"


def computed_row(edit_id, columns):
    """The row a UNION SELECT with exactly len(columns) computed cells returns, or None."""
    m = UNION.match(edit_id)
    if not m or not re.fullmatch(CELL + ("," + CELL) * (len(columns) - 1), m[1]):
        return None
    a, b = re.match(CELL, m[1]).groups()
    return {c: "NOCTIS%d" % (int(a) * int(b)) for c in columns}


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

    def _json(self, obj):
        self._send(200, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        m = re.fullmatch(re.escape(BASE) + r"/wp-content/plugins/([a-z-]+)/readme\.txt", self.path)
        if not m or m[1] not in PLUGINS:
            self._send(404, "Not found")
            return
        title, old, fixed = PLUGINS[m[1]]
        if MODE == "other":
            title, old = "Another Plugin", "1.0"
        version = old if OLD or MODE == "other" else fixed
        self._send(200, f"\ufeff=== {title} ===\r\nContributors: enituretechnology\r\nStable tag: {version}\r\n\r\n== Description ==\r\n")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != BASE + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
            return
        form = {k: v[0] for k, v in parse_qs(data, keep_blank_values=True).items()}
        action = form.get("action", "")
        if MODE != "vuln":
            self._send(400, "0")
            return
        edit_id = form.get("edit_id", "")
        if action == "en_wd_edit_warehouse":
            row = computed_row(edit_id, PUROLATOR_COLS) or computed_row(edit_id, TABLE_COLS)
            self._json([row] if row else [])
        elif action in ("en_edit_shipping_rule", "en_unishippers_ltl_edit_shipping_rule"):
            row = computed_row(edit_id, RULE_COLS)
            self._json({"rule_data": row or False, "product_tags_markup": ""})
        elif action == "engtz_wd_save_dropship" and form.get("dropship_city") == "!":
            # The city is refused after the SELECT ran: nothing is written, the answer is "false".
            m = re.fullmatch(r"x' UNION SELECT SLEEP\((\d+)\)((?:,1)*)-- -", form.get("nickname", ""))
            if m and m[2].count(",1") == len(TABLE_COLS) - 1:
                time.sleep(min(int(m[1]), 10))
            self._send(200, "false")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
