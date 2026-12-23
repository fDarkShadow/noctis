#!/usr/bin/env python3
"""WordPress plugin readme mock for the CVE-2026-42413 / 48199 / 95526 tests.

LOT491_PRODUCT picks the plugin, LOT491_MODE (vuln|patched) its release,
LOT491_VARIANT: "other" (another plugin's readme), "catchall" (answers every request with the
same page), "subdir" (site under /wordpress),
"bundled" (folder "sermone"), "fourpart" (release 1.1.4.4).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT491_PRODUCT", "")
VULN = os.environ.get("LOT491_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT491_VARIANT", "")

# slug -> (title line, affected version, unaffected version)
READMES = {
    "snapshotify": ('=== Snapshotify - All-in-One Backup & Restore & Migrate ===', "1.3.6", "1.3.7"),
    "sermone-online-sermons-management": ("=== Sermon'e - Sermons Online ===", "1.0.2", "1.0.3"),
    "woo-bulk-editor": ('=== BEAR - Bulk Editor and Products Manager Professional for WooCommerce by Pluginus.Net ===', "1.2.1", "1.2.3"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>", "text/html")
        if VARIANT == "subdir":
            if not path.startswith("/wordpress/"):
                return self._send(404, "Not found", "text/html")
            path = path[len("/wordpress"):]
        title, old, new = READMES[PRODUCT]
        if VARIANT == "other":
            title = "=== Some Other Plugin ==="
        name = "README.txt" if PRODUCT.startswith("sermone") else "readme.txt"
        if VARIANT == "bundled":
            name, slug = "readme.txt", "sermone"
        else:
            slug = PRODUCT
        if path == f"/wp-content/plugins/{slug}/{name}":
            version = old if VULN else new
            if VARIANT == "fourpart":
                version = "1.1.4.4"
            return self._send(200, f"{title}\nContributors: noctis\nStable tag: {version}\n\n== Changelog ==\n")
        return self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
