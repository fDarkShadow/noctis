#!/usr/bin/env python3
"""WordPress mock for the CVE-2026-40767 / 40774 / 40775 / 40776 / 40781 tests.

LOT344_PRODUCT picks the plugin, LOT344_MODE (vuln|patched) its release,
LOT344_VARIANT: "readme_only" (only the readme answers), "other" (another plugin's readme),
"catchall" (answers every request alike), "subdir" (site under /wordpress),
"unrestricted" (wpForo without any restricted forum).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT344_PRODUCT", "")
VULN = os.environ.get("LOT344_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT344_VARIANT", "")

# product -> (slug, readme file, title line, vulnerable version, fixed version)
READMES = {
    "wpforo": ("wpforo", "readme.txt", "\ufeff=== wpForo Forum ===", "3.0.1", "3.0.2"),
    "booking": ("booking-package", "readme.txt", "=== Booking Package ===", "1.7.06", "1.7.07"),
    "royal": ("royal-mcp", "readme.txt", "=== Royal MCP ===", "1.4.2", "1.4.3"),
    "eventin": ("wp-event-solution", "readme.txt",
                "===Eventin \u2013 Event Calendar, Event Registration, Tickets & Booking===", "4.1.8", "4.1.9"),
    "reviewx": ("reviewx", "README.txt", "=== ReviewX \u2013 Multi-Criteria Reviews for WooCommerce ===",
                "2.3.6", "2.3.7"),
}
NONCE = "0a1b2c3d4e"
FORBIDDEN = {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.", "data": {"status": 401}}


def post(title, url):
    return f'<li class=""><p class="posttitle">\n<a href="{url}">{title}</a></p></li>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, value):
        # WordPress escapes slashes the way PHP's json_encode does.
        self._send(code, json.dumps(value, separators=(",", ":")).replace("/", "\\/"))

    def _catchall(self):
        self._json(200, {"success": True, "data": {"html": "<ul>" + post("Any", "") + "</ul>"}})

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if VARIANT == "subdir":
            if not path.startswith("/wordpress/"):
                return self._send(404, "Not found", "text/html")
            path = path[len("/wordpress"):]
        slug, readme, title, old, new = READMES[PRODUCT]
        if path == f"/wp-content/plugins/{slug}/{readme}":
            if VARIANT == "other":
                title = "=== Some Other Plugin ==="
            version = old if VULN else new
            if VARIANT == "catchall":
                version = new
            return self._send(200, f"{title}\nContributors: noctis\nStable tag: {version}\n\n== Changelog ==\n",
                              "text/plain")
        if VARIANT == "catchall":
            return self._catchall()
        if VARIANT == "readme_only":
            return self._send(404, "Not found", "text/html")
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if PRODUCT == "eventin":
            if route == "/eventin/v1/nonce" and VULN:
                return self._json(200, {"nonce": NONCE})
            if route == "/eventin/v2/orders":
                if VULN and self.headers.get("X-WP-Nonce") == NONCE:
                    return self._json(200, {"total_items": 3, "items": [{"id": 1}]})
                return self._json(401, FORBIDDEN)
        if PRODUCT == "reviewx" and route == "/reviewx/api/v1/user/current/plan":
            if not VULN:
                return self._json(401, FORBIDDEN)
            return self._json(426, {"status": "ERROR", "code": 42600, "message": "Please update.",
                                    "details": "", "locale": "en_US", "data": {"errors": None}})
        return self._send(404, "Not found", "text/html")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        if VARIANT == "catchall":
            return self._catchall()
        path = urlsplit(self.path).path
        if VARIANT == "subdir":
            path = path[len("/wordpress"):] if path.startswith("/wordpress/") else ""
        action = form.get("action", [""])[0]
        if (PRODUCT != "wpforo" or VARIANT in ("readme_only", "other") or path != "/wp-admin/admin-ajax.php"
                or action != "wpforo_load_ajax_widget_RecentPosts"):
            return self._send(400, "0", "text/html")
        args = json.loads(form.get("post_args", ["{}"])[0])
        items = post("Public hello", "http://forum.example/community/main-forum/public-hello/")
        # 3.0.2 forces the permission check back on; restricted posts are listed without a link.
        if VULN and args.get("check_private") is False and VARIANT != "unrestricted":
            items += post("Staff only", "")
        return self._json(200, {"success": True, "data": {"html": f"<ul>{items}</ul>"}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
