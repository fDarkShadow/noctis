#!/usr/bin/env python3
# Mock of five WordPress plugins (lot 6049): their readme files and, for NS Simple Intro Loader,
# the loader script that prints a query parameter (MOCK_PRODUCT selects one plugin).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# slug: (readme file, readme of the affected release, readme of a later hypothetical release)
# A None later release means the plugin is absent: no fixed release exists and the readme has no
# reliable version.
PRODUCTS = {
    "shipdeo-woo": (
        "README.txt",
        "Shipdeo\n\n== Description ==\n\n== Changelog ==\n\n= 1.2.8 =\n- Bug fixing\n\n= 1.2.7 =\n- Webhook\n",
        "Shipdeo\n\n== Description ==\n\n== Changelog ==\n\n= 1.2.9 =\n- Escaping\n\n= 1.2.8 =\n- Bug fixing\n",
    ),
    "wp-ad-management": (
        "README.txt",
        "===Ads24 Lite - Ultimate WP Ads Manager Plugin===\r\nContributors: Rakesh007\r\nStable tag: 1.0\r\n",
        "===Ads24 Lite - Ultimate WP Ads Manager Plugin===\r\nContributors: Rakesh007\r\nStable tag: 1.1\r\n",
    ),
    "ns-simple-intro-loader": (
        "readme.txt",
        "=== NS Simple Intro Loader ===\nTested up to: 5.9\nStable tag: 2.2.3\n\n== Changelog ==\n\n= 2.2.3 =\n",
        "=== NS Simple Intro Loader ===\nTested up to: 6.7\nStable tag: 2.2.4\n\n== Changelog ==\n\n= 2.2.4 =\n",
    ),
    "rws-enquiry": (
        "readme.txt",
        "=== RWS Enquiry And Lead Follow-up ===\r\n\r\nStable tag: 5.7\r\nVersion: 2.1\r\n",
        None,
    ),
    "social2blog": ("readme.txt", "=== Social2Blog ===\nStable tag: trunk\n\n== Description ==\n\nDiscontinued\n", None),
}
MODE = os.environ.get("MOCK_MODE", os.environ.get("MOCK_DEFAULT", "patched"))
SLUG = os.environ.get("MOCK_PRODUCT", "social2blog")
VARIANT = os.environ.get("MOCK_VARIANT", "")
NAME, AFFECTED, LATER = PRODUCTS[SLUG]
BASE = os.environ.get("MOCK_PREFIX", "") + f"/wp-content/plugins/{SLUG}"
LOADER = f"{BASE}/assets/js/ns-simple-intro-loader-custom.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>Welcome {unquote(self.path)}</body></html>", "text/html")
        if VARIANT == "echo":
            # echoes every parameter raw, but is not the plugin
            return self._send(200, f"loaderText: {unquote(url.query)}\n", "text/html")
        if SLUG == "ns-simple-intro-loader" and url.path == LOADER and VARIANT not in ("other", "blocked"):
            text = parse_qs(url.query).get("ns_loader_text", ["Website is ready!1"])[0]
            if MODE != "vuln" or VARIANT == "handpatched":
                text = html.escape(text)
            return self._send(
                200,
                "jQuery(document).ready(function($) {\n\t$('#nsSimLoader').introLoader({\n"
                f"\t    animation: {{ options: {{\n\t\t\t\tloaderText: '{text}',\n\t    }} }}\n\t}});\n}});",
                "text/html; charset=UTF-8",
            )
        if url.path != f"{BASE}/{NAME}":
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
        readme = AFFECTED if MODE == "vuln" else LATER
        if readme is None:
            return self._send(404, "Not found")
        self._send(200, readme)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
