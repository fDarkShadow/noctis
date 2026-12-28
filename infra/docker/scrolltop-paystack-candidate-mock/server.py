#!/usr/bin/env python3
"""WordPress-like mock for five plugin CVE tests (four version files and one reflected sink)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# "1": only the readme answers (no page holds the form).
VERSION_ONLY = os.environ.get("LOT_VERSION_ONLY", "") == "1"
NO_README = os.environ.get("LOT_NO_README", "") == "1"
# Install directory of the WordPress site, e.g. "/blog".
BASE = os.environ.get("LOT_BASE", "")

# product -> (slug, affected readme, later readme). Titles and layouts copy the official packages.
READMES = {
    "CVE-2025-23651": (
        "scroll-to-top-builder",
        "=== Scroll Top - WordPress Scroll to Top plugin ===\nStable tag: 1.3.3\n\n== Changelog ==\n= 1.3.3 =\n",
        "=== Scroll Top - WordPress Scroll to Top plugin ===\nStable tag: 1.3.4\n\n== Changelog ==\n= 1.3.4 =\n",
    ),
    "CVE-2025-23652": (
        "add-custom-content-after-post",
        "=== Add custom content after post ===\r\n\r\nContributors: fazua\r\n\r\n== Changelog ==\r\n",
        "=== Add custom content after post ===\r\nStable tag: 1.1\r\n\r\n== Changelog ==\r\n",
    ),
    "CVE-2025-23653": (
        "cf7-calendly-integration",
        "=== Form To Online Booking ===\nContributors: nabeeltahir12\nStable tag: trunk\n",
        "=== Form To Online Booking ===\nContributors: nabeeltahir12\nStable tag: 1.1\n",
    ),
    "CVE-2025-23655": (
        "cf7-paystack-add-on",
        "=== Contact Form 7 - Paystack Add-on ===\r\nStable tag: 1.2.3\r\n\r\n= [1.2.3]- 2021-01-15 =\r\n",
        "=== Contact Form 7 - Paystack Add-on ===\r\nStable tag: 1.2.4\r\n",
    ),
    "CVE-2025-23657": (
        "salesforce-wordpress-to-candidate",
        "=== WordPress-to-candidate for Salesforce CRM ===\nStable tag: 1.0.1\n\n== Changelog ==\n\n= 1.0.1 =\n",
        "=== WordPress-to-candidate for Salesforce CRM ===\nStable tag: 1.0.2\n",
    ),
}
SINK = "CVE-2025-23657"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        vuln = MODE == "vuln"
        path = url.path
        if BASE:
            path = path[len(BASE):] if path.startswith(BASE + "/") else ""
        if PRODUCT in READMES:
            slug, old, new = READMES[PRODUCT]
            if path == "/wp-content/plugins/%s/readme.txt" % slug and not NO_README:
                if MODE == "other":
                    return self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0\n")
                # A patched site whose form answers keeps the affected number: the active check must win.
                keep = PRODUCT == SINK and not VERSION_ONLY
                return self._send(200, old if vuln or keep else new)
        if PRODUCT == SINK and not VERSION_ONLY and MODE != "other":
            route = query.get("rest_route", [""])[0]
            if path == "/" and route.startswith("/wp/v2/"):
                link = "http://%s%s/join-us/" % (self.headers.get("Host", "localhost"), BASE)
                found = [{"link": link}] if route == "/wp/v2/pages" else []
                return self._send(200, json.dumps(found).replace("/", "\\/"), "application/json")
            if path == "/join-us/":
                value = query.get("job_c", [""])[0]
                if not vuln:
                    value = html.escape(value)
                return self._send(
                    200,
                    '<form class="w2llead" method="post">\n<input type=hidden name=job_c value=%s></form>\n' % value,
                    "text/html",
                )
        if url.path == "/":
            return self._send(200, "<html><body>Home</body></html>", "text/html")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
