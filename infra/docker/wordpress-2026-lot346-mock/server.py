#!/usr/bin/env python3
"""WordPress mock for the CVE-2026-42687 / 48835 / 48872 / 48881 / 48970 tests.

LOT346_PRODUCT picks the plugin, LOT346_MODE (vuln|patched) its release,
LOT346_VARIANT: "subdir" (installed under /blog), "other" (another plugin's readme),
"readme_only" (no PayPal connection), "noreadme" (readme blocked).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT346_PRODUCT", "")
VULN = os.environ.get("LOT346_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT346_VARIANT", "")
BASE = "/blog" if VARIANT == "subdir" else ""

# product -> (slug, readme title, contributor, vulnerable version, fixed version)
READMES = {
    "eventprime": ("eventprime-event-calendar-management", "=== EventPrime – Events Calendar, Bookings and Tickets ===", "metagauss", "4.3.2.1", "4.3.2.2"),
    "wpforms": ("wpforms-lite", "=== WPForms - Easy Form Builder for WordPress - Contact Forms, Payment Forms, Surveys, & More ===", "wpforms", "1.10.0.4", "1.10.0.5"),
    "embedpress": ("embedpress", "=== EmbedPress – PDF Embedder, Embed PDF viewer, YouTube Videos, 3D FlipBook, Social feeds & more ===", "EmbedPress", "4.5.2", "4.5.3"),
    "truebooker": ("truebooker-appointment-booking", "=== TrueBooker - Appointment Booking and Scheduler System ===", "Preyantechnosys", "1.1.9", "1.2.0"),
    "rsssl": ("really-simple-ssl", "=== Really Simple Security - Simple and Performant Security (formerly Really Simple SSL)===", "RogierLankhorst", "9.5.10", "9.5.10.1"),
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
        self.wfile.write(data)

    def do_GET(self):
        slug, title, contrib, old, new = READMES[PRODUCT]
        if self.path == f"{BASE}/wp-content/plugins/{slug}/readme.txt" and VARIANT != "noreadme":
            if VARIANT == "other":
                title, contrib = "=== Some Other Plugin ===", "someone"
            version = old if VULN else new
            readme = f"{title}\r\nContributors: {contrib}\r\nStable tag: {version}\r\n\r\n== Changelog ==\r\n\r\n= {version} =\r\n* x\r\n"
            return self._send(200, readme, "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        rest = url.path == f"{BASE}/wp-json/wpforms/ppc/webhooks" or (
            url.path == f"{BASE}/" and url.query == "rest_route=/wpforms/ppc/webhooks")
        if PRODUCT == "wpforms" and rest and VARIANT not in ("readme_only", "other"):
            message = "Webhook signature verification failed."
            if VULN:
                try:
                    json.loads(body)
                except ValueError:
                    return self._send(400, "Bad request")
                message = "PayPal event type is not whitelisted."
            reply = {"code": "wp_die", "message": message, "data": {"status": 500}, "additional_errors": []}
            return self._send(500, json.dumps(reply), "application/json")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
