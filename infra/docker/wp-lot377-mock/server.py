#!/usr/bin/env python3
"""WordPress plugins of the 2026 CVE lot 377.

WP377_PRODUCT: learn-manager | tainacan | my-calendar | eventer | bookingpress
WP377_MODE:    vuln | patched
WP377_VARIANT: "" | other (another product on the same paths) | namesake (eventer: the wordpress.org plugin)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("WP377_PRODUCT", "learn-manager")
VULN = os.environ.get("WP377_MODE", "patched") == "vuln"
OTHER = os.environ.get("WP377_VARIANT", "") == "other"
NAMESAKE = os.environ.get("WP377_VARIANT", "") == "namesake"

# product -> (slug, readme header, vulnerable version, fixed version)
PLUGINS = {
    "eventer": ("eventer", "Eventer - WordPress Event & Booking Manager", "4.4.2", "4.4.4"),
    "bookingpress": ("bookingpress-appointment-booking",
                     "Appointment Booking Calendar Plugin and Scheduling Plugin \u2013 BookingPress",
                     "1.1.28", "1.5.6"),
}
SLEEP = re.compile(r"SLEEP\((\d+)\)")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _sleep(self, text):
        m = SLEEP.search(text)
        if VULN and m:
            time.sleep(min(int(m.group(1)), 10))

    def do_GET(self):
        parts = urlsplit(self.path)
        if PRODUCT in PLUGINS:
            slug, header, vuln, fixed = PLUGINS[PRODUCT]
            if OTHER:
                header = "Another Plugin"
            if parts.path == "/wp-content/plugins/%s/readme.txt" % slug:
                if NAMESAKE and PRODUCT == "eventer":
                    return self._send(200, "=== Eventer ===\nStable tag: 0.1.1\nShortcodes\n* [eventer_submit_form]\n", "text/plain")
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (header, vuln if VULN else fixed), "text/plain")
        query = parse_qs(parts.query)
        if PRODUCT == "tainacan" and parts.path == "/wp-json/tainacan/v2/items":
            if OTHER:
                return self._send(404, "Not found")
            self._sleep(query.get("geoquery[0][key]", [""])[0])
            return self._send(200, '{"items":[],"template":"","filters":[],"filters_arguments":[]}',
                              "application/json; charset=UTF-8")
        if PRODUCT == "my-calendar" and parts.path == "/my-calendar/":
            if OTHER:
                return self._send(200, "<html><body><div id='events'>Our calendar</div></body></html>")
            self._sleep(unquote_plus(query.get("mc_auth", [""])[0]))
            return self._send(200, "<html><body><div id='my-calendar' class='mc-main mcjs calendar'></div></body></html>")
        if parts.path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if PRODUCT != "learn-manager" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if (not OTHER and VULN and form.get("action") == "jslearnmanager_ajax"
                and form.get("jslmsmod") == "jslearnmanager" and form.get("task") == "getMessagekey"):
            return self._send(200, "admin_jslearnmanager")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
