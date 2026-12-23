#!/usr/bin/env python3
"""WordPress booking/security plugins for CVE-2026-40789, -42384, -42411, -42666 and -42667.

PRODUCT: amelia | ssa | cloudsecure | salon | bookly | other. MODE: vuln | patched.
PROBE=off makes the active endpoints unavailable (version-only branch).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "other")
VULN = os.environ.get("MODE", "patched") == "vuln"
PROBE = os.environ.get("PROBE", "on") != "off"

# product -> (slug, readme title, vulnerable release, fixed release)
PLUGINS = {
    "amelia": ("ameliabooking", "Booking for Appointments and Events Calendar - Amelia", "2.2", "2.2.1"),
    "ssa": ("simply-schedule-appointments",
            "Appointment Booking Calendar \u2014 Simply Schedule Appointments Booking Plugin", "1.6.11.0", "1.6.11.2"),
    "cloudsecure": ("cloudsecure-wp-security", "CloudSecure WP Security", "1.4.7", "1.4.8"),
    "salon": ("salon-booking-system", "Salon Booking System - Free Version", "10.30.23", "10.30.26"),
    "bookly": ("bookly-responsive-appointment-booking-tool",
               "Online Scheduling and Appointment Booking System \u2013 Bookly", "27.4", "27.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _amelia_page(self):
        settings = {"general": {"itemsPerPage": 12, "gMapApiKey": "" if VULN else False}, "notifications": {}}
        if VULN:
            settings["notifications"]["whatsAppAccessToken"] = ""
        else:
            settings["notifications"]["whatsAppEnabled"] = False
        # The real page prints the object after more than 80 KB of theme markup.
        return ("<html><body><!--" + "x" * 80000 + "--><script>var wpAmeliaSettings = "
                + json.dumps(settings, separators=(",", ":")) + ";</script></body></html>")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        plugin = PLUGINS.get(PRODUCT)
        if plugin and url.path == f"/wp-content/plugins/{plugin[0]}/readme.txt":
            version = plugin[2] if VULN else plugin[3]
            return self._send(200, f"=== {plugin[1]} ===\nContributors: vendor\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "amelia" and PROBE:
            if query.get("rest_route") == ["/wp/v2/pages"] and query.get("search") == ["amelia"]:
                link = f"http://{self.headers.get('Host', 'localhost')}/book-now/"
                return self._send(200, json.dumps([{"link": link}], separators=(",", ":")).replace("/", "\\/"), "application/json")
            if url.path == "/book-now/":
                return self._send(200, self._amelia_page())
        if (PRODUCT == "salon" and PROBE and url.path == "/wp-admin/admin-ajax.php"
                and query.get("action") == ["salon"] and query.get("method") == ["calendar"]):
            if not VULN:
                return self._send(403, '{"success":false}', "application/json")
            return self._send(200, '{"success":1,"render":"","statusCounts":{"pending":0},"upcomingToday":0,'
                                   '"upcomingTodayBookings":[]}', "application/json")
        if url.path == "/":
            return self._send(200, "<html><body>WordPress site</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if (PRODUCT == "bookly" and PROBE and url.path == "/wp-admin/admin-ajax.php"
                and parse_qs(url.query).get("action") == ["bookly_cloud_zapier"]):
            try:
                api_key = json.loads(parse_qs(body)["json_data"][0]).get("api_key")
            except (KeyError, ValueError, AttributeError):
                api_key = None
            # PHP: "secret" == true holds, "secret" === true does not.
            if VULN and api_key is True:
                return self._send(200, "[]", "application/json; charset=UTF-8")
            return self._send(200, "Bookly: You do not have sufficient permissions to access this page.")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
