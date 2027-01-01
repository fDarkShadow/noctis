#!/usr/bin/env python3
"""WordPress sites for the lot 6535 checks.

LOT6535_PRODUCT picks genix, estonian, helpie, appmysite or quotes, LOT6535_MODE vuln or patched,
LOT6535_PREFIX a sub-directory install. LOT6535_VARIANT: noreadme (no readme), noroute (readme only),
catchall (every path answers the same 200), other (another product), session (AppMySite 3.15.0,
whose route requires a session).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT6535_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT6535_PRODUCT", "")
PREFIX = os.environ.get("LOT6535_PREFIX", "")
VARIANT = os.environ.get("LOT6535_VARIANT", "")

# product: (slug, readme title, vulnerable version, fixed version)
PLUGINS = {
    "genix": ("support-genix-lite", "Support Genix - Helpdesk & Customer Support Ticket System", "1.4.23", "1.4.24"),
    "estonian": ("estonian-shipping-methods-for-woocommerce", "Estonian Shipping Methods for WooCommerce",
                 "1.7.2", "1.11.2"),
    "helpie": ("helpie-faq", "Helpie FAQ — Accordion, Docs & Knowledge Base", "1.45", "1.46"),
    "appmysite": ("appmysite", "Convert WordPress to app | AppMySite", "3.14.0", "3.15.1"),
    "quotes": ("easy-quotes", "Easy Quotes", "1.2.4", "1.2.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")))

    def _error(self, status, code, message):
        self._json(status, {"code": code, "message": message, "data": {"status": status}})

    def do_GET(self):
        if VARIANT == "catchall":
            return self._send(200, "<html><head><title>Welcome</title></head></html>", "text/html")
        if VARIANT == "other" or PRODUCT not in PLUGINS:
            return self._send(404, "Not found", "text/plain")
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        slug, title, old, new = PLUGINS[PRODUCT]
        version = old if VULN else new
        if VARIANT == "session":
            version = "3.15.0"
        if VARIANT != "noreadme" and path == f"/wp-content/plugins/{slug}/readme.txt":
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n"
                                   f"= {version} =\n* Release.\n", "text/plain")
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if path == "/index.php" and route and VARIANT != "noroute":
            # Support Genix 1.4.24 removes the legacy routes
            if PRODUCT == "genix" and VULN and route == "/apbd-wps/v1/system/heart-bit":
                return self._json(200, {"status": True, "msg": "pulse", "data": {"is_logged_in": False}})
            # Easy Quotes 1.2.5 keeps the editor routes but requires edit_posts
            if PRODUCT == "quotes" and route == "/layart/v1/fonts-categories":
                if not VULN:
                    return self._error(401, "rest_forbidden", "Sorry, you are not allowed to do that.")
                return self._json(200, [{"label": "All", "value": -1}, {"label": "Sans-serif", "value": 1},
                                        {"label": "Serif", "value": 2}])
            # AppMySite 3.14 runs the handler for anyone, 3.15 asks for a session or the parameter first
            if PRODUCT == "appmysite" and route == "/wc/v3/ams-profile-meta":
                if not VULN:
                    return self._error(400, "rest_missing_callback_param", "Missing parameter(s): id")
                if VARIANT == "session":
                    return self._error(401, "rest_forbidden", "Sorry, you are not allowed to do that.")
                return self._json(400, {"message": "There is a problem with your input!",
                                        "error": "id: Field is required!"})
        if route:
            return self._error(404, "rest_no_route", "No route was found matching the URL and request method.")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
