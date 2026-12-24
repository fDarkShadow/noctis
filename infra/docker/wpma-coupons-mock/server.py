#!/usr/bin/env python3
"""Mock of the FunnelKit Automations public coupons route (CVE-2025-2186).

WPMA_MODE
  vuln     Adds the injected UNION row when its condition holds; the unknown automation then fails (3.5.1).
  vuln_rest  Same, with plain permalinks only (?rest_route=).
  patched  Casts id to an integer (3.5.2).
  no_woo   WooCommerce inactive: the route refuses to answer.
  down     The route fails on every request.
  other    WordPress without the plugin.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPMA_MODE", "patched")
ROUTE = "/autonami-app/autonami/coupons/"
CRASH = '{"code":500,"message":"Call to undefined method WP_Error::get_automation_meta_data()","data":{"status":500,"error_data":[]}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        pretty = url.path == "/wp-json" + ROUTE and MODE != "vuln_rest"
        plain = url.path == "/" and query.get("rest_route") == ROUTE
        if MODE == "other" or not (pretty or plain):
            self._send(404, '{"code":"rest_no_route"}')
            return
        if MODE == "no_woo":
            self._send(400, '{"code":400,"message":"WooCommerce is not active"}')
            return
        if MODE == "down":
            self._send(500, CRASH)
            return
        m = re.search(r"UNION SELECT .* WHERE (\d+)\*(\d+)=(\d+)-- -$", query.get("id", ""))
        if MODE.startswith("vuln") and m and int(m[1]) * int(m[2]) == int(m[3]):
            self._send(500, CRASH)
            return
        self._send(200, '{"code":200,"message":"","result":[],"limit":0,"offset":0}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
