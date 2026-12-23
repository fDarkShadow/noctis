#!/usr/bin/env python3
"""Mock for Cacti, Dokan Pro, Tourfic, Motors and MainWP Child (CVE 2026)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT365_MODE", "patched") == "vuln"
APP = os.environ.get("LOT365_APP", "tourfic")
# Test variants: "libs-only" (Dokan Pro assets of bundled libraries only),
# "no-inventory" (Tourfic rooms that do not track bookings).
VARIANT = os.environ.get("LOT365_VARIANT", "")

PLUGINS = {
    "mainwp-child": ("MainWP Child - Securely Connects to the MainWP Dashboard", "6.1.1", "6.1.2"),
    "motors": ("Motors – Car Dealership & Classified Listings Plugin", "1.4.109", "1.4.110"),
    "tourfic": ("Tourfic – AI Powered Travel Booking", "2.22.7", "2.22.8"),
}
SLUGS = {"motors-car-dealership-classified-listings": "motors"}
NONCE = "0a1b2c3d4e"
ROOMS = '<table class="tf-availability-table"><tr><td>Double</td><td><input name="post_id" type="hidden" value="13"></td></tr></table>'
NO_ROOMS = '<div class="tf-room-table">No rooms available for the selected date.</div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        m = re.match(r"^/wp-content/plugins/([a-z0-9-]+)/readme\.txt$", path)
        if m and SLUGS.get(m.group(1), m.group(1)) == APP and APP in PLUGINS:
            title, old, new = PLUGINS[APP]
            v = old if VULN else new
            return self._send(200, f"=== {title} ===\nStable tag: {v}\n\n== Changelog ==\n\n= {v} =\n* Fixes.\n", "text/plain")
        if APP == "cacti" and path == "/index.php":
            v = "1.2.30" if VULN else "1.2.31"
            # "de": the German footer has no pipe after the version.
            footer = f"Version {v} 2004-2026" if VARIANT == "de" else f"Version {v} | (c) 2004-2026"
            return self._send(200, f"<title>Login to Cacti</title><div class='versionInfo'>{footer}</div>")
        if APP == "dokan-pro" and path in ("/", "/store-listing/", "/shop/"):
            v = "5.0.4" if VULN else "5.0.5"
            lib = '<script src="/wp-content/plugins/dokan-pro/assets/vendors/izimodal/iziModal.min.js?ver=1.5.1"></script>\n<script src="/wp-content/plugins/dokan-pro/assets/js/jquery-ui-timepicker-addon.min.js?ver=1.6.3"></script>\n'
            own = "" if VARIANT == "libs-only" else f'<link href="/wp-content/plugins/dokan-pro/assets/css/dokan-pro.css?ver={v}" rel="stylesheet">\n'
            return self._send(200, "<html>\n" + lib + own + "</html>")
        if APP == "tourfic":
            if query.get("rest_route") == ["/wp/v2/tf_hotel"]:
                return self._send(200, '[{"id":13,"link":"http:\\/\\/shop.example\\/hotels\\/sea-hotel\\/"}]', "application/json")
            if path == "/hotels/sea-hotel/":
                return self._send(200, f'<input type="hidden" id="tf_room_avail_nonce" name="tf_room_avail_nonce" value="{NONCE}" />')
        if APP == "motors" and path == "/":
            return self._send(200, f"<script>\nvar stm_security_nonce = '{NONCE}';\n</script>")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        get = lambda k: form.get(k, [""])[0]
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if APP == "tourfic" and get("action") == "tf_room_availability":
            if get("tf_room_avail_nonce") != NONCE:
                return self._send(200, "")
            injected = VULN and VARIANT != "no-inventory" and get("post_id").endswith("WHERE 7=7")
            return self._send(200, NO_ROOMS if injected else ROOMS)
        if APP == "motors" and get("action") == "stm_ajax_buy_car_online":
            if get("security") != NONCE:
                return self._send(403, "-1")
            if VULN and get("car_id") and get("price"):
                url = f"http:\\/\\/shop.example\\/checkout\\/?add-to-cart={int(get('car_id'))}"
                return self._send(200, '{"status":"success","redirect_url":"' + url + '"}', "application/json")
            return self._send(200, '{"status":"Error"}', "application/json")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
