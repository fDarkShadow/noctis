#!/usr/bin/env python3
"""WordPress mock for the Tickera, School Management, AnimateGL, RSVP and Moving Users 2024 feeds (MOCK_PRODUCT).

MOCK_MODE: vuln | patched. MOCK_VARIANT: "" | noreadme (school: asset versions only) | other (WordPress without the plugin) | blocked (plugin
requests refused, public files only) | catchall (same 200 page for everything) | open-listing (Moving
Users export folder answers HEAD for any name). MOCK_PREFIX mounts WordPress under a sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "tickera")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
FIXED = MODE == "patched"

# product: (slug, readme title, affected version, fixed version, home-page assets)
PRODUCTS = {
    "tickera": ("tickera-event-ticketing-system", "Tickera - WordPress Event Ticketing", "3.5.4.8", "3.5.4.9",
                ["css/front.css", "js/cart.js"]),
    "school": ("school-management", "School Management", "93.0.0", "93.2.1", []),
    "animategl": ("animategl", "AnimateGL Animations for WordPress", "1.4.23", "1.4.24",
                  ["css/animategl.css", "js/lib/animategl.min.js"]),
    "rsvp": ("rsvp", "RSVP and Event Management", "2.7.13", "2.7.14", ["assets/css/rsvp_plugin.css"]),
    "moving-users": ("moving-users", "Moving Users", "1.05", "1.10", []),
}
EXPORT = "moving_users_2024-12-01_10-20-30.json"
LABELS = '{"WORDPRESS_INSTALLATION_URL":"WORDPRESS INSTALLATION URL","API_KEY_LOGIN_ERROR":"Error"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _handle(self, args):
        if VARIANT == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        slug, title, old, new, assets = PRODUCTS[PRODUCT]
        version = new if FIXED else old
        present = VARIANT != "other"
        blocked = VARIANT == "blocked"
        if VARIANT == "noreadme" and PRODUCT == "school":
            assets = ["assets/css/style.css", "assets/js/custom.js"]

        readme = "README.txt" if PRODUCT == "animategl" else "readme.txt"
        if present and path == f"/wp-content/plugins/{slug}/{readme}" and VARIANT != "noreadme":
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        exports = "/wp-content/uploads/moving-users/"
        if present and PRODUCT == "moving-users" and path.startswith(exports) and not blocked:
            if path == exports:
                links = "" if FIXED else f'<a href="{EXPORT}">{EXPORT}</a>'
                return self._send(200, f"<html><title>Index of {exports}</title>{links}</html>")
            if VARIANT == "open-listing" or (not FIXED and path == exports + EXPORT):
                return self._send(200, '{"user":[]}', "application/json")
            return self._send(404, "Not found")
        if path == "/wp-admin/admin-ajax.php":
            if blocked:
                return self._send(403, "Forbidden")
            if present and PRODUCT == "animategl" and args.get("action") == "agl_json" and not FIXED:
                return self._send(403, "-1")
            return self._send(400, "0")
        if path == "/wp-admin/admin-post.php" and present and PRODUCT == "rsvp" and not blocked:
            if FIXED:
                return self._send(500, "<p>You do not have sufficient permissions to access this page.</p>")
            if query.get("rsvp-bulk-action") == "delete" and query.get("_wpnonce"):
                return self._send(500, "<p>Nope! Security check failed!</p>")
            return self._send(200, "")
        if path == "/":
            if (present and PRODUCT == "tickera" and not blocked and query.get("tickera") == "tickera_translation"
                    and "api_key" in query):
                return self._send(200, '{"pass":""}' if FIXED else LABELS, "application/json")
            # RSVP registers its styles without a version: WordPress appends its own
            ver = "6.7.1" if PRODUCT == "rsvp" else version
            links = "".join(f'<link href="{PREFIX}/wp-content/plugins/{slug}/{a}?ver={ver}" />'
                            for a in assets) if present else ""
            return self._send(200, f"<html><head>{links}</head><body>WordPress</body></html>")
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_HEAD(self):
        self._handle({})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        self._handle({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
