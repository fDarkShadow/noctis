#!/usr/bin/env python3
"""Mock for five WordPress plugin feeds. PRODUCT picks the plugin, LAB_MODE is vuln or patched.
Variants: OTHER=1 (the slug serves another plugin's readme), NO_PROBE=1 (the reflection is unavailable:
Booking Calendar asks for a nonce, amCharts preview is not served), NO_PRINT=1 (amCharts preview answers without the posted script), OLD=1 (early release readme: Simple
Calendar under its former name, MM-Breaking News without its shortcode)."""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "mmbn")
VULN = os.environ.get("LAB_MODE", "patched") == "vuln"
OTHER = os.environ.get("OTHER") == "1"
NO_PROBE = os.environ.get("NO_PROBE") == "1"

# slug, readme head, vulnerable release, fixed release
PLUGINS = {
    "mmbn": ("mm-breaking-news", "=== Plugin Name ===\nContributors: mmilan81\n", "0.7.9", "0.8.0"),
    "pixelcat": ("facebook-conversion-pixel", "=== Pixel Cat - Conversion Pixel Manager ===\n", "3.0.5", "3.0.6"),
    "simplecal": ("google-calendar-events", "=== Simple Calendar - Google Calendar Plugin ===\n", "3.4.2", "3.4.3"),
    "booking": ("booking", "\ufeff=== WP Booking Calendar ===\nContributors: wpdevelop\n", "10.5", "10.6"),
    "amcharts": ("amcharts-charts-and-maps", "=== amCharts: Charts and Maps ===\n", "1.4.4", "1.4.5"),
}


def readme():
    slug, head, old, new = PLUGINS[PRODUCT]
    if os.environ.get("OLD") == "1":
        if PRODUCT == "simplecal":
            head, old = "=== Google Calendar Events ===\n", "2.4.0"
        if PRODUCT == "mmbn":
            old = "0.5.3"
    if OTHER:
        head = "=== Some Other Plugin ===\nContributors: someone\n"
    extra = "\nShow lists with [mm-breaking-news].\n" if PRODUCT == "mmbn" and not OTHER and os.environ.get("OLD") != "1" else ""
    return "/wp-content/plugins/" + slug + "/readme.txt", head + "Stable tag: " + (old if VULN else new) + "\n" + extra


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
        path, text = readme()
        if urlsplit(self.path).path == path:
            return self._send(200, text, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        value = lambda name: form.get(name, [""])[0]
        if PRODUCT == "booking" and url.path == "/wp-admin/admin-ajax.php" and value("action") == "WPBC_FLEXTIMELINE_NAV":
            if NO_PROBE:
                return self._send(200, "<strong>Error!</strong> Request do not pass security check!")
            ident = value("timeline_obj[html_client_id]")
            if not VULN:
                ident = re.sub(r"<[^>]*>", "", ident)
            return self._send(200, '<script type="text/javascript">wpbc_timeline_obj["%s"] = {};</script>' % ident)
        if PRODUCT == "amcharts" and url.path == "/" and url.query == "amcharts_preview=1" and not NO_PROBE:
            if VULN and os.environ.get("NO_PRINT") != "1":
                return self._send(200, "<html><body>%s<script>\n      %s    </script></body></html>"
                                  % (value("amcharts_html"), value("amcharts_javascript")))
            return self._send(200, "<html><body><h1>Home</h1></body></html>")
        self._send(404, escape(url.path))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
