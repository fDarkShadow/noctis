#!/usr/bin/env python3
"""WordPress mock for the Podlove Web Player, Tickera, Time Slots, Easy Forms and Dropshipping checks."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

APP = os.environ.get("WP_APP", "other")
VULN = os.environ.get("WP_MODE", "patched") == "vuln"
CASE = os.environ.get("WP_CASE", "")
PLUGINS = "/wp-content/plugins/"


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

    def _home(self, assets):
        tags = "".join(f'<script src="{PLUGINS}{a}"></script>' for a in assets)
        return self._send(200, f"<html><head>{tags}</head><body>Welcome</body></html>", "text/html")

    def do_GET(self):
        if CASE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        handler = getattr(self, "_" + APP, None)
        if handler is None:
            return self._send(404, "Not found")
        path, _, query = self.path.partition("?")
        return handler(path, query)

    def _podlove(self, path, query):
        version = "5.7.3" if VULN else "5.7.4"
        if path == "/" and query.startswith("rest_route=/podlove-web-player/shortcode/post/"):
            if CASE == "norest":
                return self._send(404, '{"code":"rest_no_route"}', "application/json")
            if VULN:
                return self._send(200, '{"title":null,"duration":null,"audio":[{"url":""}],"chapters":[],"show":{},"transcripts":[]}', "application/json")
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}', "application/json")
        if path == "/":
            return self._home([f"podlove-web-player/web-player/embed.js?ver={version}", f"podlove-web-player/js/cache.js?ver={version}"])
        return self._send(404, "Not found")

    def _tickera(self, path, query):
        version = "3.5.2.6" if VULN else "3.5.2.7"
        if path == "/wp-admin/admin-post.php" and "tc_preview=1" in query:
            if VULN and CASE not in ("translated", "readme"):
                return self._send(200, "Something went wrong. Ticket does not exists.", "text/html")
            if CASE == "translated" and VULN:
                return self._send(200, "Ce billet n'existe pas.", "text/html")
            return self._send(200, "", "text/html")
        if path == "/":
            if CASE == "readme":
                return self._home([])
            return self._home([f"tickera-event-ticketing-system/css/front.css?ver={version}"])
        if path == PLUGINS + "tickera-event-ticketing-system/readme.txt":
            # 3.5.2.x ships a stale stable tag: the changelog heading carries the release.
            return self._send(200, f"=== Tickera - WordPress Event Ticketing ===  \nStable tag: 3.4.8.4\n\n== Changelog ==\n= {version} 28/03/2024 =\n* fix\n= 3.5.2.5 26/03/2024 =\n")
        return self._send(404, "Not found")

    def _slots(self, path, query):
        if CASE == "allempty" and not path.startswith(PLUGINS):
            return self._send(200, "[]", "application/json")
        if path == "/" and query.startswith("cp_slots_action=mv"):
            if CASE == "version":
                return self._home([])
            return self._send(200, "[]" if VULN else "Authentication required", "text/html")
        if path == "/":
            return self._home(["wp-time-slots-booking-form/js/public.js"] if CASE == "noreadme" else [])
        if CASE == "noreadme":
            return self._send(404, "Not found")
        if path == PLUGINS + "wp-time-slots-booking-form/README.txt":
            return self._send(200, f"=== WP Time Slots Booking Form ===\nStable tag: {'1.2.11' if VULN else '1.2.12'}\n\n== Description ==\n")
        return self._send(404, "Not found")

    def _yikes(self, path, query):
        # No fixed release exists; 6.9.1 stands for any later one.
        version = "6.9.0" if VULN else "6.9.1"
        if CASE == "asset":
            if path == "/":
                return self._home([f"yikes-inc-easy-mailchimp-extender/public/js/form-submission-helpers.min.js?ver={version}"])
            return self._send(404, "Not found")
        if path == PLUGINS + "yikes-inc-easy-mailchimp-extender/readme.txt":
            return self._send(200, f"\ufeff=== Easy Forms for Mailchimp ===\r\nStable tag: {version}\r\n\r\n== Description ==\r\n")
        return self._send(404, "Not found")

    def _dropshipping(self, path, query):
        version = "5.0.4" if VULN else "6.0.1"
        base = PLUGINS + "woocommerce-dropshipping/"
        if CASE == "stale":
            # Readme left behind by the release, changelog up to date.
            if path == base + "readme.txt":
                return self._send(200, "=== WooCommerce Dropshipping ===\nStable tag: 4.0.0\n")
            if path == base + "changelog.txt":
                return self._send(200, f"*** WooCommerce Dropshipping Changelog ***\n\n2024-01-10 - version {version}\n")
        if CASE == "changelog":
            if path == base + "changelog.txt":
                return self._send(200, f"*** WooCommerce Dropshipping Changelog ***\n\n2024-01-10 - version {version}\n* Update.\n\n2023-05-02 - version 4.9.0\n* Fix.\n")
        elif not CASE and path == base + "readme.txt":
            return self._send(200, f"=== WooCommerce Dropshipping ===\nStable tag: {version}\n\n== Description ==\n")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
