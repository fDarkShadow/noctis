#!/usr/bin/env python3
"""WordPress mock for CVE-2024-29924, -29928, -29931, -30194 and -30195 (MOCK_PRODUCT picks the plugin)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT5041_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "other": another product answers on the same paths; "noreflect": the sermon archive hides its
# filter box; "libs": the home page only loads the bundled slider library under its own numbering
SOURCE = os.environ.get("MOCK_SOURCE", "")

READMES = {
    # product: (slug, title, vulnerable, fixed)
    "premium": ("wpdm-premium-packages", "Premium Packages - Sell Digital Products Securely", "5.8.2", "5.8.3"),
    "sermons": ("advanced-sermons", "Advanced Sermons", "3.1", "3.2"),
    "maps": ("wp-google-maps", "WP Go Maps (formerly WP Google Maps)", "9.0.29", "9.0.30"),
    "sunshine": ("sunshine-photo-cart", "Sunshine Photo Cart: Free Client Galleries for Photographers", "3.1.1", "3.1.2"),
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

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT in READMES:
            slug, title, vuln, fixed = READMES[PRODUCT]
            version = vuln if VULN else fixed
            if url.path == f"/wp-content/plugins/{slug}/readme.txt":
                if SOURCE == "other":
                    title = "Another Plugin"
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n"
                                       f"= {version} =\n* Release\n\n= 1.0 =\n* First\n", "text/plain")
            if PRODUCT == "sermons" and url.path == "/" and query.get("post_type") == ["sermons"]:
                word = query.get("s", [""])[0]
                if not VULN:
                    word = html.escape(word)
                title_tag = f"<title>Search Results for &#8220;{html.escape(word)}&#8221;</title>"
                box = f"<p class='asp-selected-keyword'>\nKeyword:\n{word} </p>"
                if SOURCE == "noreflect":
                    box = ""
                if SOURCE == "other":
                    box = f"<p class='search-term'>{word}</p>"
                return self._send(200, f"<html><head>{title_tag}</head><body>{box}</body></html>")
        if PRODUCT == "royalslider" and url.path == "/":
            version = "3.4.2" if VULN else "3.4.3"
            base = "/wp-content/plugins/new-royalslider/lib/royalslider"
            if SOURCE == "other":
                base = "/wp-content/plugins/another-slider/lib/royalslider"
            src = f"{base}/jquery.royalslider.min.js?ver={'9.5.7' if SOURCE == 'libs' else version}"
            return self._send(200, f'<html><head><script src="{src}"></script></head><body>Home</body></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
