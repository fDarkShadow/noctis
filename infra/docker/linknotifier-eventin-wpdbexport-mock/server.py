#!/usr/bin/env python3
"""WordPress mock for CVE-2025-6851, 7813, 49408, 23774 and 23781.

WPLOT_MODE: vuln, patched, fixed4037 (Eventin 4.0.37: affected version, proxy closed), other (another site
that answers 200 to everything), oldtitle (Eventin 4.0.34, whose readme title does not start with the name)."""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPLOT_MODE", "patched")
VULN = MODE == "vuln"

READMES = {
    "broken-link-notifier/readme.txt": ("=== Broken Link Notifier ===", "1.3.0", "1.3.1"),
    "templately/README.txt": ("=== Templately – Elementor & Gutenberg Template Library ===", "3.2.7", "3.2.8"),
    "wp-event-solution/readme.txt": ("===Eventin - Event Manager, Events Calendar, Booking ===", "4.0.36", "4.0.38"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        args = parse_qs(url.query, keep_blank_values=True)
        if MODE == "other":
            return self._send(200, "<html><body>Welcome. The site address is siteurl.</body></html>")
        if args.get("action") == ["proxy_image"]:
            return self._proxy_image(args.get("url", [""])[0])
        name = url.path.removeprefix("/wp-content/plugins/")
        if name in READMES:
            header, old, new = READMES[name]
            version = old if VULN else new
            if MODE == "fixed4037" and name.startswith("wp-event-solution"):
                version = "4.0.37"
            if MODE == "oldtitle" and name.startswith("wp-event-solution"):
                header = "===Events Calendar, Event Booking, Registrations and Event Tickets - Eventin==="
                version = "4.0.34"
            return self._send(200, f"{header}\nContributors: x\nStable tag: {version}\n", "text/plain")
        if url.path == "/wp-admin/admin-post.php":
            if VULN and "wpdb_sql" in args:
                location = f"http://{self.headers.get('Host')}/wp-admin/tools.php?page=wpdb-sql&status=noselect"
                return self._send(302, "", headers=[("Location", location)])
            if VULN and args.get("page") == ["wmwpoie_export"] and "export_options" in args and "option_ids[]" in args:
                body = '{\n    "options": {\n        "siteurl": "http:\\/\\/mock",\n        "home": "http:\\/\\/mock"\n    },\n    "no_autoload": []\n}'
                disposition = "attachment; filename=mock_wp_options_2025_01_01_00_00_00.json"
                return self._send(200, body, "application/json", [("Content-Disposition", disposition)])
            return self._send(200, "")
        return self._send(404, "Not found")

    def _proxy_image(self, target):
        # Eventin <= 4.0.36 only checks that the URL contains the vendor's image host, then fetches it.
        if not VULN or "https://product.themewinter.com" not in target or not target.startswith("http://"):
            return self._send(404, "")
        try:
            urllib.request.urlopen(target, timeout=5).read()
        except OSError:
            pass
        return self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
