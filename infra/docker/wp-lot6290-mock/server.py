#!/usr/bin/env python3
"""WordPress mock for CVE-2025-15463 (ACF Extended) and CVE-2025-15488 (Responsive Plus)."""
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln | patched | other (no plugin) | nowoo (vulnerable, action renders nothing) | noreadme (vulnerable, readme
# blocked) | echo (every POST answers the posted text)
MODE = os.environ.get("WP_MODE", "patched")
OLD = MODE in ("vuln", "nowoo", "noreadme")
# slug -> (readme header, vulnerable version, fixed version)
PLUGINS = {
    "acf-extended": ("=== Advanced Custom Fields: Extended ===\n", "0.9.2.3", "0.9.2.4"),
    "responsive-add-ons": ("=== Responsive Plus - Starter Templates ===\nContributors: cyberchimps\n",
                           "3.4.2", "3.4.3"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = self.path.split("/")
        if MODE not in ("other", "noreadme", "echo") and len(parts) == 5 \
                and parts[1:3] == ["wp-content", "plugins"] and parts[4] == "readme.txt" and parts[3] in PLUGINS:
            head, old, new = PLUGINS[parts[3]]
            return self._send(200, "%sStable tag: %s\n" % (head, old if OLD else new), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if MODE == "echo":
            return self._send(200, raw)
        form = urllib.parse.parse_qs(raw)
        if self.path != "/wp-admin/admin-ajax.php" or MODE == "other" \
                or form.get("action") != ["update_responsive_woo_free_shipping_left_shortcode"]:
            return self._send(400, "0")
        if MODE == "nowoo":
            return self._send(200, "null", "application/json")
        value = form.get("content_rech_data", [""])[0] if OLD else ""
        reach = value or "You have Free delivery!"
        text = value or "Buy for $50.00 more and get free shipping"
        html = "<span class='responsive-woo-free-shipping' data-content='%s' data-reach='%s'>%s</span>" % (
            value, reach, text)
        self._send(200, json.dumps(html).replace("</", "<\\/"), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
