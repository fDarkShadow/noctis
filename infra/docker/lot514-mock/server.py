#!/usr/bin/env python3
"""Mock for the lot 514 tests: OpenHealth, Archon, FunnelKit, ELEX HelpDesk and Klarna for WooCommerce.

LOT514_MODE: vuln | patched
LOT514_VARIANT: "" (default) | nojs (Klarna script not loaded) | catchall (every address answers the same page) |
                fail500 (every API address but the record list fails) |
samejson (every API address but health answers the configuration) | other (none of the products)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT514_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT514_VARIANT", "")

READMES = {
    "funnel-builder": ("=== FunnelKit - Funnel Builder for WooCommerce Checkout ===\nContributors: teamfunnelkit, xlplugins\n",
                       "3.16.0.6", "3.17.0"),
    "elex-helpdesk-customer-support-ticket-system": (
        "=== ELEX WordPress HelpDesk & Customer Ticketing System ===\nContributors: ELEXtensions\n", "3.3.7", "3.3.8"),
    "klarna-payments-for-woocommerce": (
        "=== Klarna for WooCommerce ===\nContributors: klarna, krokedil, automattic\n", "4.13.3", "4.13.4"),
}
ADDRESS = {"given_name": "", "family_name": "", "email": "", "street_address": "", "country": "SE"}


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
        path = url.path
        if VARIANT == "catchall":
            self._send(200, '<title>OpenHealth</title> {"status":"ok","adapter":"web","concurrency":{},'
                            '"config":{"botName":"Archon"},"database":"sqlite"}', "text/html")
            return
        if VARIANT == "other":
            self._send(404, "Not found", "text/plain")
            return
        if VARIANT == "fail500" and path.startswith("/api/") and path != "/api/health-data":
            self._send(500, "Internal Server Error", "text/plain")
            return
        if VARIANT == "samejson" and path.startswith("/api/") and path != "/api/health":
            self._send(200, {"config": {"botName": "Archon", "assistant": "claude"}, "database": "sqlite"})
            return
        for slug, (head, old, new) in READMES.items():
            if path == f"/wp-content/plugins/{slug}/readme.txt":
                self._send(200, f"{head}Stable tag: {old if VULN else new}\n", "text/plain")
                return
        if path == "/" and parse_qs(url.query).get("order-pay") == ["0"] and VARIANT != "nojs":
            params = {"testmode": "yes", "order_pay_page": "1", "order_id": "0", "order_key": None,
                      "submit_button_selectors": ["input#place_order"],
                      "addresses": {"billing": ADDRESS, "shipping": ADDRESS} if VULN else None}
            js = json.dumps(params, separators=(",", ":"))
            self._send(404, f'<html><script>\nvar klarna_payments_params = {js};\n</script></html>', "text/html")
        elif path == "/login":
            self._send(200, "<html><head><title>OpenHealth</title></head></html>", "text/html")
        elif path == "/api/health-data":
            self._send(401, {"error": "Unauthorized"})
        elif path.startswith("/api/health-data/"):
            if VULN:
                self._send(500, "Internal Server Error", "text/plain")
            else:
                self._send(401, {"error": "Unauthorized"})
        elif path == "/api/health":
            self._send(200, {"status": "ok", "adapter": "web", "concurrency": {"active": 0},
                             "runningWorkflows": 0, "version": "0.11.1"})
        elif path == "/api/config":
            if VULN:
                self._send(200, {"config": {"botName": "Archon", "assistant": "claude"}, "database": "sqlite"})
            else:
                self._send(401, {"error": "Authentication required"})
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
