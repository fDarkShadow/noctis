#!/usr/bin/env python3
"""WordPress sites for the CVE-2025-10648 / 10694 / 10705 / 10731 tests.

WP_PRODUCT: ym, userfeedback, mxchat or reviewx.
WP_VERSION: vuln or patched.
WP_MODE: "" (normal), other (another plugin's readme, no routes), hidden (no readme),
         catchall (every path answers the same 200 page), blocked (readme only, the
         vulnerable route does not answer; for reviewx, a site not connected).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "ym")
VULN = os.environ.get("WP_VERSION", "patched") == "vuln"
MODE = os.environ.get("WP_MODE", "")

PLUGINS = {
    "ym": ("login-with-yourmembership", "readme.txt", "===YourMembership Single Sign On - YM SSO Login===", "1.1.7", "1.1.8"),
    "userfeedback": ("userfeedback-lite", "readme.txt", "=== User Feedback - Create Interactive Feedback Form ===", "1.8.0", "1.9.0"),
    "mxchat": ("mxchat-basic", "readme.txt", "=== MxChat - AI Chatbot for WordPress ===", "2.4.6", "2.4.7"),
    "reviewx": ("reviewx", "README.txt", "=== ReviewX \u2013 WooCommerce Product Reviews ===", "2.2.12", "2.3.0"),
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

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        slug, readme, title, old, new = PLUGINS[PRODUCT]
        if url.path.startswith("/wp-content/plugins/"):
            if MODE == "hidden" or url.path != f"/wp-content/plugins/{slug}/{readme}":
                return self._send(404, "Not found")
            if MODE == "other":
                title, old = "=== Another Plugin ===", "1.0.0"
            version = old if VULN or MODE == "other" else new
            return self._send(200, f"{title}\r\nStable tag: {version}\r\n", "text/plain")
        route = query.get("rest_route", [""])[0]
        if MODE not in ("other", "blocked"):
            if PRODUCT == "ym" and url.path == "/" and query.get("option") == ["show_attr"] and VULN:
                return self._send(200, '<div class="test_window">TEST SUCCESSFUL</div><img src="/wp-content/plugins/'
                                  'login-with-yourmembership/includes/images/green_check.png"/>'
                                  '<p>ATTRIBUTES RECEIVED:</p><table></table></div>')
            if PRODUCT == "userfeedback" and url.path == "/wp-admin/admin-post.php":
                if VULN and query.get("page") == ["userfeedback_onboarding"]:
                    return self._send(200, '<div id="userfeedback-onboarding"></div><script>var userfeedback = '
                                      '{"admin_email":"owner@example.org"};</script>')
                return self._send(200, "")
        if PRODUCT == "reviewx" and MODE != "other" and route.startswith("/reviewx/api/v1/synced/data"):
            if not VULN or MODE == "blocked":
                return self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                                        "data": {"status": 401}})
            post_type = query.get("post_type", ["product"])[0]
            return self._json(404, {"status": "ERROR", "code": 40400,
                                    "message": "File not found for post_type: " + post_type,
                                    "details": "", "locale": "en_US", "data": []})
        if url.path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
