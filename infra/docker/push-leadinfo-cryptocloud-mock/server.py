#!/usr/bin/env python3
"""WordPress with Push notification for Mobile and Web app (CVE-2025-48127), Leadinfo
(CVE-2025-48271) or CryptoCloud (CVE-2025-48147).

MOCK_PLUGIN: push, leadinfo or cryptocloud. MOCK_MODE: vuln, patched (the route refuses
anonymous callers, newer readme), bypass (push 2.0.4: /wp-json/ refuses, ?rest_route=
runs), guarded (push 2.0.4: both forms refuse), readme204 (push 2.0.4 readme only), readme (no route reachable, old readme), catchall (every
request answers an empty 200). MOCK_PREFIX: directory WordPress lives under.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PLUGIN = os.environ.get("MOCK_PLUGIN", "push")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
READMES = {
    "push": ("push-notification-mobile-and-web-app/README.txt",
             "=== Push notification for Mobile and Web app ===\nStable tag: {}\n", "2.0.3", "2.0.5"),
    "leadinfo": ("leadinfo/readme.txt", "=== Leadinfo  ===\r\nStable tag: {}\r\n", "1.1", "2.1.5"),
    "cryptocloud": ("cryptocloud-crypto-payment-gateway/readme.txt",
                    "=== CryptoCloud - Crypto Payment Gateway ===\r\nStable tag:{}\r\n", "2.1.2", "3.0.1"),
}
REST_HEADERS = (("Access-Control-Expose-Headers", "X-WP-Total, X-WP-TotalPages, Link"),)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _rest_error(self, code, slug, message):
        body = json.dumps({"code": slug, "message": message, "data": {"status": code}}, separators=(",", ":"))
        self._send(code, body, headers=REST_HEADERS)

    def _route(self):
        """The path below the WordPress directory, or None when outside of it."""
        if not self.path.startswith(PREFIX + "/"):
            return None
        return self.path[len(PREFIX):]

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200)
        route = self._route()
        path, text, old, new = READMES[PLUGIN]
        if route == f"/wp-content/plugins/{path}":
            version = new if MODE == "patched" else old
            if PLUGIN == "push" and MODE in ("bypass", "guarded", "readme204"):
                version = "2.0.4"
            return self._send(200, text.format(version), "text/plain")
        pretty = route == "/wp-json/push-notify/v1/get-user-tokens"
        plain = route == "/?rest_route=/push-notify/v1/get-user-tokens"
        if PLUGIN == "push" and (pretty or plain):
            if MODE == "vuln" or (MODE == "bypass" and plain):
                return self._rest_error(400, "get_user_token", "User ID not provider.")
            if MODE in ("patched", "guarded", "bypass"):
                return self._rest_error(401, "rest_forbidden", "API Key required.")
        self._rest_error(404, "rest_no_route", "No route was found matching the URL and request method.")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200, headers=REST_HEADERS)
        route = self._route()
        if PLUGIN == "leadinfo" and route in ("/wp-json/leadinfo/v1/tracker_code",
                                              "/?rest_route=/leadinfo/v1/tracker_code"):
            if MODE == "vuln":
                return self._send(200, headers=REST_HEADERS)
            if MODE == "patched":
                return self._rest_error(401, "rest_forbidden", "Sorry, you are not allowed to do that.")
        if PLUGIN == "cryptocloud" and route and route.startswith("/?wc-api="):
            if route == "/?wc-api=wc_gateway_cryptocloud" and MODE != "readme":
                if MODE == "vuln":
                    return self._send(200, ct="text/html")
                return self._send(400, "Empty data", "text/html")
            return self._send(400, "-1", "text/html")
        self._rest_error(404, "rest_no_route", "No route was found matching the URL and request method.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
