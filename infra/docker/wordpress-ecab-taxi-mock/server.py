#!/usr/bin/env python3
# Mock of WordPress with E-cab Taxi Booking Manager (CVE-2025-8898).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("ECAB_MODE", "patched") == "vuln"
API_OFF = os.environ.get("ECAB_API") == "off"
OTHER = os.environ.get("ECAB_OTHER") == "1"

SETTINGS = '{"api_enabled":"on","api_authentication_type":"application_password","api_rate_limit":60}'
FORBIDDEN = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'
NO_ROUTE = '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/wp-json/mptbm/v1/settings", "/?rest_route=/mptbm/v1/settings"):
            if API_OFF or OTHER:
                return self._send(404, NO_ROUTE)
            return self._send(200, SETTINGS) if VULN else self._send(401, FORBIDDEN)
        if self.path == "/wp-content/plugins/ecab-taxi-booking-manager/readme.txt":
            title = "Some Other Plugin" if OTHER else "Taxi Booking Manager for Woocommerce | E-cab"
            if API_OFF:  # title carried by the earlier 1.3.0 builds
                title = "Taxi Booking Manager for WooCommerce - WordPress plugin | Ecab"
            version = "1.3.0" if VULN else "1.3.1"
            return self._send(200, f"=== {title} ===\nStable tag: trunk\n\n== Changelog ==\n"
                                   f"= {version} =\n1. changes\n= 1.2.9 =\n1. changes\n", "text/plain")
        return self._send(404, NO_ROUTE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
