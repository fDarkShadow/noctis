#!/usr/bin/env python3
"""WordPress plugin readme files and two REST routes (static replies).

CVE_PRODUCT: wplegalpages | yaycurrency | antideo-email-validator | cubewp-framework | wp-event-solution
CVE_MODE:    vuln (last affected release) | patched (first fixed release)
CVE_VARIANT: "" | other (another plugin's readme, no route) | catchall (same reply to every URL)
             | old_readme (affected release with the plugin's earlier title and contributors)
             | readme_only (REST API closed, readme still served)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

# slug -> (readme title, contributors, last affected, first fixed)
PLUGINS = {
    "wplegalpages": ("Privacy Policy Generator : WP Legal Pages", "wplegalpages", "3.5.4", "3.5.5"),
    "yaycurrency": ("YayCurrency - WooCommerce Multi-Currency Switcher", "YayCommerce", "3.3", "3.3.1"),
    "antideo-email-validator": ("Antideo Email Validator", "antideo", "1.0.10", "1.0.11"),
    "cubewp-framework": ("CubeWP - All-in-One Dynamic Content Framework", "cubewp1211", "1.1.27", "1.1.28"),
    "wp-event-solution": ("Eventin - Event Calendar, Tickets & Booking", "arraytics", "4.1.12", "4.1.13"),
}
SLUG = os.environ.get("CVE_PRODUCT", "wplegalpages")
TITLE, AUTHOR, LAST, FIXED = PLUGINS[SLUG]
VULN = os.environ.get("CVE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CVE_VARIANT", "")
VERSION = LAST if VULN else FIXED
if VARIANT == "old_readme":
    TITLE, AUTHOR, VERSION = {"wplegalpages": ("WPLegalPages", "WPEka Club", "3.0.0"),
                              "wp-event-solution": ("WP Events Manager & Event Tickets Plugin", "ataurr, themewinter", "2.4.0")}[SLUG]
if VARIANT == "other":
    TITLE, AUTHOR = "Hello Dolly", "matt"


def readme():
    if SLUG == "antideo-email-validator":
        # The real readme keeps "Stable tag: 1.0" for every release.
        log = "= V1.0 - 01.09.2020\nFirst version\n\n= V%s - 15.04.2024\nFixes\n" % LAST
        if not VULN:
            log += "\n= V%s - 12.03.2026\nSecurity hardening\n" % FIXED
        return "=== %s ===\nContributors: %s\nStable tag: 1.0\n\n== Changelog ==\n\n%s" % (TITLE, AUTHOR, log)
    return "=== %s ===\nContributors: %s\nStable tag: %s\n" % (TITLE, AUTHOR, VERSION)


NO_ROUTE = '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}'
POST_RECORD = ('{"total_posts":1,"paged":1,"max_num_pages":1,"posts":[{"ID":1,"post_title":"Hello world!",'
               '"post_status":"publish",%s"post_name":"hello-world"}]}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        path = unquote(self.path)
        if VARIANT == "catchall":
            if self.command == "POST":
                return self._send(400, '{"code":"missing_data","message":"Missing data parameter","data":{"status":400}}')
            return self._send(200, POST_RECORD % '"post_password":"",')
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            return self._send(200, readme(), "text/plain")
        if VARIANT in ("other", "readme_only"):
            return self._send(404, "Not found", "text/plain")
        if SLUG == "yaycurrency" and self.command == "POST" and path == "/?rest_route=/yaycurrency/v1/exchange-rate":
            if VULN:
                return self._send(400, '{"code":"missing_data","message":"Missing data parameter","data":{"status":400}}')
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}')
        if SLUG == "cubewp-framework" and self.command == "GET" and path.startswith("/?rest_route=/cubewp-posts/v1/query&"):
            return self._send(200, POST_RECORD % ('"post_password":"",' if VULN else ""))
        if path.startswith("/?rest_route="):
            return self._send(404, NO_ROUTE)
        return self._send(404, "Not found", "text/plain")

    do_GET = do_POST = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
