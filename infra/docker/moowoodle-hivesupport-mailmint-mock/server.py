#!/usr/bin/env python3
"""MooWoodle, GTM Kit, Simple WP Events, Hive Support and Mail Mint mock.

MODE vuln: affected releases, data readable. MODE patched: fixed releases.
VARIANT samples: Simple WP Events log holding only the entries shipped with 1.9.0; noleak: affected releases whose data is not reachable; other: unrelated plugins under the
same folders, with look-alike replies; catchall: the same page for every request.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOGLEAK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOGLEAK_VARIANT", "")

READMES = {
    "moowoodle/readme.txt": ("MooWoodle - WordPress & Moodle LMS Integration Bridge", "3.2.4", "3.2.5"),
    "gtm-kit/readme.txt": ("GTM Kit - Google Tag Manager & GA4 integration", "2.4.0", "2.4.1"),
    "simple-wp-events/README.txt": ("Simple WP Events", "1.9.0", "1.9.1"),
    "hive-support/readme.txt": ("Hive Support | AI-Powered Help Desk", "1.2.6", "1.2.7"),
    "mail-mint/README.txt": ("Email Marketing for WordPress - Mail Mint", "1.17.7", "1.17.8"),
}

LEAKS = {
    "/wp-content/uploads/mw-logs/error.txt": (
        "text/plain",
        "24/12/2026 10:00:00: MooWoodle Log file Created\n\n24/12/2026 10:00:05: Course synchronisation started\n",
    ),
    "/wp-content/debug.log": (
        "text/plain",
        "[24-Dec-2026 10:00:00 UTC] GTM Kit: purchase event datalayer\n[24-Dec-2026 10:00:00 UTC] Array\n(\n)\n",
    ),
    "/wp-content/plugins/simple-wp-events/logs.txt": (
        "text/plain",
        '2026-12-24 10:00:00 a:2:{s:6:"action";s:21:"wpe_registration_form";s:9:"form_data";a:0:{}}\r\n',
    ),
}

SAMPLES = (
    '2025-04-17 08:09:53 a:2:{s:6:"action";s:21:"wpe_registration_form";s:9:"form_data";a:0:{}}\r\n'
    '2025-04-23 06:55:24 a:2:{s:6:"action";s:16:"wpe_update_entry";s:8:"formData";a:0:{}}\r\n'
)

ROUTES = {
    "/hivesupport/v1/tickets": (
        '{"success":true,"data":{"tickets":[{"id":"1","title":"NOCTIS_MOCK"}],"alltickets":1,'
        '"fetched_ticekts":1,"total_filtered_tickets":1}}'
    ),
    "/mrm/v1/wp/admins": '{"admins":[{"label":"admin@mock.invalid","value":"1"}],"success":true}',
}

REFUSED = {
    "/hivesupport/v1/tickets": (401, '{"code":"rest_forbidden","message":"Not logged in","data":{"status":401}}'),
    "/mrm/v1/wp/admins": (200, '{"code":401,"message":"Sorry, you are not authorized to perform this action."}'),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path.startswith("/wp-json/"):
            route = url.path[len("/wp-json"):]

        if VARIANT == "catchall":
            return self._send(200, "<html><body>root:x:0:0:root:/root:/bin/bash</body></html>", "text/html")

        readme = url.path.removeprefix("/wp-content/plugins/")
        if readme in READMES:
            name, old, new = READMES[readme]
            if VARIANT == "other":
                name, old = "Another Plugin", "1.0.0"
            return self._send(200, f"=== {name} ===\nStable tag: {old if VULN else new}\n")

        if VARIANT == "other":
            if url.path in LEAKS:
                return self._send(200, "2026-12-24 10:00:00 Another plugin: log file created\n")
            if route in ROUTES:
                return self._send(200, '{"success":true,"data":{"tickets":[],"admins":[]}}', "application/json")
        elif VARIANT == "samples":
            if url.path == "/wp-content/plugins/simple-wp-events/logs.txt":
                return self._send(200, SAMPLES)
        elif VULN and VARIANT != "noleak":
            if url.path in LEAKS:
                return self._send(200, LEAKS[url.path][1], LEAKS[url.path][0])
            if route in ROUTES:
                return self._send(200, ROUTES[route], "application/json")
        elif route in REFUSED:
            code, body = REFUSED[route]
            return self._send(code, body, "application/json")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
