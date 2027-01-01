#!/usr/bin/env python3
"""WordPress mock for the lot 6467 tests (CVE-2025-14080/14146/14155/14173/14280). It writes nothing."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6467_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6467_VARIANT", "")
BASE = os.environ.get("LOT6467_BASE", "")
NONCE = "a1b2c3d4e5"


def readme(title, contributors, stable):
    return (f"=== {title} ===\nContributors: {contributors}\nTags: mock\nStable tag: {stable}\n\n"
            f"== Changelog ==\n\n= {stable if stable != 'trunk' else '1.0.1'} =\n* release\n")


READMES = {
    "frontend-post-submission-manager-lite": readme(
        "Frontend Post Submission Manager Lite - Frontend Posting WordPress Plugin", "wpshuffle",
        "1.2.5" if VULN else "1.2.6"),
    "booking": "\ufeff" + readme("Booking Calendar", "wpdevelop, oplugins", "10.14.10" if VULN else "10.14.11"),
    "premium-addons-for-elementor": readme(
        "Premium Addons for Elementor - Powerful Elementor Templates & Widgets", "Leap13",
        "4.11.53" if VULN else "4.11.54"),
    "pixelyoursite": readme("PixelYourSite - Your smart PIXEL (TAG) & API Manager", "PixelYourSite",
                            "11.1.5" if VULN else "11.1.5.1").replace("=== ", "===", 1).replace(" ===", "===", 1),
}
# Perfit WooCommerce has no fixed release: the patched host simply does not have the plugin.
if VULN:
    READMES["perfit-woocommerce"] = readme("Perfit WooCommerce", "PerfitDev", "trunk")

FORM_PAGE = ('<html><head><script>var other_obj = {"ajax_nonce":"0000000000"};</script></head><body><form class="fpsml-front-form" data-alias="guest_post_form">'
             '<input type="hidden" name="form_alias" value="guest_post_form"/></form>'
             '<script>var fpsml_js_obj = {"ajax_url":"/wp-admin/admin-ajax.php","ajax_nonce":"' + NONCE +
             '"};</script></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, value):
        self._send(200, json.dumps(value), "application/json")

    def _route(self):
        url = urlsplit(self.path)
        path = url.path
        if BASE:
            if not path.startswith(BASE + "/"):
                return None, {}
            path = path[len(BASE):]
        return path, parse_qs(url.query, keep_blank_values=True)

    def do_GET(self):
        path, query = self._route()
        if path is None or VARIANT == "absent":
            return self._send(404, "Not found")
        if VARIANT == "other" and path.endswith("/readme.txt"):
            return self._send(200, readme("Another Plugin", "someone", "1.0.0"))
        if path == "/wp-content/plugins/pixelyoursite/logs/pys_debug.log":
            if VARIANT == "catchall" or (VULN and VARIANT != "nolog"):
                return self._send(200, "2027-01-01T00:00:00+00:00 debug mock entry\n")
            return self._send(403, "Forbidden", "text/html")
        if VARIANT == "catchall" and path.endswith(".log"):
            return self._send(200, "2027-01-01T00:00:00+00:00 debug mock entry\n")
        parts = path.split("/")
        if len(parts) == 5 and parts[1:3] == ["wp-content", "plugins"] and parts[4] == "readme.txt":
            if parts[3] in READMES:
                return self._send(200, READMES[parts[3]])
            return self._send(404, "Not found")
        if path == "/wp-admin/admin-ajax.php" and query.get("action") == ["get_elementor_template_content"]:
            if VARIANT == "noajax":
                return self._send(400, "0")
            template = query.get("templateID", [""])[0]
            if not template:
                return self._json({"success": False, "data": "Empty Template ID"})
            return self._json({"success": False, "data": "Empty Content" if VULN else "Invalid Template ID"})
        if path == "/" and "rest_route" in query:
            if VARIANT == "noform":
                return self._json([])
            return self._json([{"link": f"http://mock.invalid{BASE}/submit-a-post/"}])
        if path == "/submit-a-post/" and VARIANT != "noform":
            return self._send(200, FORM_PAGE, "text/html")
        if path == "/":
            return self._send(200, "<html><body>Blog</body></html>", "text/html")
        return self._send(404, "Not found")

    do_HEAD = do_GET

    def do_POST(self):
        path, _ = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if path != "/wp-admin/admin-ajax.php" or data.get("action") != ["fpsml_form_process"]:
            return self._send(400, "0")
        if data.get("_wpnonce") != [NONCE]:
            return self._send(403, "No script kiddies please!!")
        form = parse_qs(data.get("form_data", [""])[0])
        if form.get("form_alias") != ["guest_post_form"] or form.get("post_id") != ["999999999999"]:
            return self._json({"status": 200, "message": "Form submission successful."})
        message = "There occurred some error." if VULN else "Unauthorized"
        if VARIANT == "translated":
            message = "Une erreur est survenue."
        return self._json({"status": 403, "message": message})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
