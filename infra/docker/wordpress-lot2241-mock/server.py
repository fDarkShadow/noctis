#!/usr/bin/env python3
# WordPress mock for Torod (CVE-2025-30936), XV Random Quotes (30971), WhatsCart (31056),
# WBW Product Table PRO (31059) and Bus Ticket Booking with Seat Reservation (31397).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "none")
VARIANT = os.environ.get("VARIANT", "")

# slug, readme title, affected release, later release
PLUGINS = {
    "torod": ("torod", "Torod", "2.1", "3.2.0"),
    "xv": ("xv-random-quotes", "XV Random Quotes", "1.41", "2.9.1"),
    "whatscart": ("WhatsCart-for-WooCommerce", "WhatsCart", "1.1.0", "1.2.0"),
    "ptpro": ("woo-producttables-pro", "Product Table PRO", "2.2.6", "2.2.7"),
    "bus": ("scw-bus-seat-reservation", "Bus Ticket Booking with Seat Reservation", "1.7", "1.8"),
}
QUOTE = ("<?xml version='1.0' encoding='UTF-8' standalone='yes'?><wp_ajax><response action='get-new-quote_1'>"
         "<quote id='1'><response_data><![CDATA[%s]]></response_data></quote></response></wp_ajax>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        slug, title, affected, later = PLUGINS.get(PRODUCT, ("none", "none", "0", "0"))
        version = affected if VULN else later
        if path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT not in ("assets", "libs"):
            if VARIANT == "other":
                title = "Another Plugin"
            return self._send(200, f"=== {title} ===\nRequires at least: 5.5\nStable tag: {version}\n", "text/plain")
        if path == "/":
            base = f"/wp-content/plugins/{slug}"
            tags = ['<script src="/wp-includes/js/jquery/jquery.min.js?ver=6.8.3"></script>']
            if VARIANT == "assets":
                tags.append(f'<script src="{base}/assets/js/frontend.js?ver={version}"></script>')
            if VARIANT == "libs":
                tags.append(f'<link href="{base}/assets/css/swiper-bundle.min.css?ver=1.0.5" rel="stylesheet">')
                tags.append(f'<script src="{base}/assets/vendor/thing.js?ver=1.1.0"></script>')
                tags.append(f'<script src="{base}/assets/js/select2.min.js?ver=1.0.6"></script>')
            return self._send(200, "<html><head>" + "".join(tags) + "</head><body>Shop</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        form = {k: v[0] for k, v in parse_qs(body).items()}
        action = form.get("action")
        sink = VULN and VARIANT not in ("nosink", "other") and self.path == "/wp-admin/admin-ajax.php"
        if sink and PRODUCT == "torod" and action == "get_regions_and_cities":
            # evaluates the one UNION SELECT shape a real database would
            m = re.fullmatch(r"0 UNION SELECT 1,2,CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\),4",
                             form.get("country_id", ""))
            out = "null"
            if m:
                value = bytes.fromhex(m[1]).decode() + str(int(m[2]) * int(m[3])) + bytes.fromhex(m[4]).decode()
                out = '"<option value=\'01\' >%s<\\/option>"' % value
            return self._send(200, '{"success":true,"data":{"regions":%s}}' % out, "application/json")
        if sink and PRODUCT == "xv" and action == "xv_random_quotes_new_quote":
            m = re.fullmatch(r",IF\((\d+)=(\d+),1,\(SELECT 1 UNION SELECT 2\)\)", form.get("sort", ""))
            ok = not form.get("sort") or bool(m and m[1] == m[2])
            return self._send(200, QUOTE % ('<div class="stray_quote-1">A quote</div>' if ok else ""), "text/xml")
        if self.path == "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
