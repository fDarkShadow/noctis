#!/usr/bin/env python3
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases; patched: fixed releases; subdir: affected, installed under /blog; other:
# other products in the same folders; echo: any page writes every query value back; blocked: affected
# releases whose payment frame does not answer.
MODE = os.environ.get("LOT6174_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"
FRAME = PLUGINS + "totalprocessing-card-payments/templates/pci-frame-external.php"
# slug: (readme file, title, affected release, fixed release)
READMES = {
    "course-booking-system": ("readme.txt", "Course Booking System", "6.1.2", "6.1.3"),
    "make-email-customizer-for-woocommerce": ("readme.txt", "Make Email Customizer for WooCommerce", "1.0.6", "1.0.7"),
    "revampcrm-woocommerce": ("README.txt", "Revamp CRM for WooCommerce", "1.1.2", "1.1.3"),
    "totalprocessing-card-payments": ("README.txt", "Total processing card payments for WooCommerce", "7.1.6", "7.1.7"),
    "wc-estimate-and-quote": ("README.txt", "WooCommerce Estimate and Quote - Live Product Cost Estimation", "1.0.2.5", "1.0.2.6"),
}


def readme(slug):
    _, title, affected, fixed = READMES[slug]
    version = fixed if FIXED else affected
    if slug in ("make-email-customizer-for-woocommerce", "revampcrm-woocommerce"):
        # The real readmes can carry a Stable tag that is not the plugin version.
        return "=== %s ===\nStable tag: 4.8\n\n== Changelog ==\n\n= %s =\n\n* Update.\n\n= 1.0.0 =\n" % (title, version)
    return "=== %s ===\nStable tag: %s\n" % (title, version)


def magic_quotes(value):
    return value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


def frame(query):
    value = magic_quotes(query.get("resourcePath", [""])[0])
    if FIXED:
        value = escape(value)
    return '<script>\n    var resourcePathVal    = "%s";\n</script>' % value


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, "".join(v for values in query.values() for v in values))
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        if MODE == "other":
            if path.startswith(PLUGINS) and path.lower().endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n", "text/plain")
            return self._send(404, "Not found")
        if MODE != "blocked" and path == FRAME and "resourcePath" in query:
            return self._send(200, frame(query))
        if path.startswith(PLUGINS):
            parts = path[len(PLUGINS):].split("/")
            if len(parts) == 2 and parts[0] in READMES and parts[1] == READMES[parts[0]][0]:
                return self._send(200, readme(parts[0]), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
