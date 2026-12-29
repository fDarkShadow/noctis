#!/usr/bin/env python3
"""Coupon Affiliates mock for CVE-2025-3598: the admin-ajax.php stats action.

vuln prints the posted commission_summary back (6.3.0); patched keeps it only as an array
and prints an empty one (6.3.1). MOCK_PREFIX serves the site under a folder. MOCK_VARIANT:
absent (plugin not active, admin-ajax answers 0) or echo (a server printing any body back).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if VARIANT == "echo":
            return self._send(200, raw)
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if VARIANT == "absent" or form.get("action") != "wcusage_update_all_stats_data":
            return self._send(400, "0")
        stats = {k: 0 for k in ("total_orders", "full_discount", "total_commission", "total_shipping", "total_count")}
        stats["commission_summary"] = form.get("stats[commission_summary]", "") if VULN else []
        self._send(200, json.dumps(stats, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
