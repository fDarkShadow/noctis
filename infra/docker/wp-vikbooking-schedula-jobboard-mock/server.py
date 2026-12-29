#!/usr/bin/env python3
"""WordPress replies for VikBooking (CVE-2025-49918), Schedula (CVE-2025-67970) and JobBoard (CVE-2025-68855)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("WPX_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPX_PRODUCT", "")
VARIANT = os.environ.get("WPX_VARIANT", "")

PLUGINS = {
    "vikbooking": ("vikbooking", "readme.txt", "VikBooking Hotel Booking Engine & PMS", "1.8.2", "1.8.3"),
    "schedula": ("schedula-smart-appointment-booking", "README.txt", "Schedula – Smart Appointment Booking", "1.0.0", "1.1"),
    "jobboard": ("job-board-light", "readme.txt", "JobBoard Job listing", "1.2.8", "1.2.9"),
}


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
        url = urlsplit(self.path)
        route = url.path
        if route == "/index.php":
            route = "/wp-json" + parse_qs(url.query).get("rest_route", [""])[0]
        slug, readme, title, vuln, fixed = PLUGINS.get(PRODUCT, ("", "", "", "", ""))
        version = vuln if VULN else fixed
        if slug and VARIANT != "noreadme" and route == f"/wp-content/plugins/{slug}/{readme}":
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n")
        if PRODUCT == "vikbooking" and route == "/":
            css = f"/wp-content/plugins/vikbooking/site/resources/vikbooking_styles.css?ver={version}"
            return self._send(200, f'<html><link rel="stylesheet" href="{css}"></html>', "text/html")
        if PRODUCT == "schedula" and route == "/wp-json/schesab/v1/customer-by-email" and VARIANT != "noroute":
            if VULN:
                return self._send(404, '{"message":"Customer not found."}', "application/json")
            return self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}', "application/json")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
