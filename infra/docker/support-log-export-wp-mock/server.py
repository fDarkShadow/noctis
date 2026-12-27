#!/usr/bin/env python3
# Mock for the Ghost (CVE-2024-34559), Import and export users (CVE-2024-38787), Justified Image Grid
# (CVE-2024-43989) and Contact Forms, Live Support, CRM (CVE-2024-49235) tests. LOT_PRODUCT picks the plugin,
# LOT_MODE the build, LOT_VARIANT an edge case: other (another plugin's readme), noleak (vulnerable build with no
# export or log file), asset (no readme, version on the home page), libs (only bundled libraries on the home page),
# catchall (every path answers the leaked content).
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "ghost")
VARIANT = os.environ.get("LOT_VARIANT", "")

# product -> (slug, readme title, vulnerable, fixed)
PLUGINS = {
    "ghost": ("ghost", "Ghost", "1.4.0", "1.5.0"),
    "users": ("import-users-from-csv-with-meta", "Import and export users and customers", "1.26.8", "1.26.9"),
    "jig": ("justified-image-grid", "Justified Image Grid", "4.6.1", "4.7"),
    "live": ("live-support-tickets", "Contact Forms, Live Support, CRM, Video Messages", "1.10.2", "1.10.3"),
}
EXPORT = '{"data":{"posts":[{"id":1,"title":"Hello world!"}],"users":[]},"meta":{}}'
LOG = "2026-01-01 10:00:00 [2] rest_contact_new: Invalid name and/or email.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, content_type="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        slug, title, vulnerable, fixed = PLUGINS[PRODUCT]
        version = vulnerable if VULN else fixed
        base = f"/wp-content/plugins/{slug}/"
        leak = EXPORT if PRODUCT == "ghost" else LOG
        if path == base + "readme.txt" and VARIANT not in ("asset", "libs"):
            if VARIANT == "other":
                title = "Another Plugin"
            tag = "trunk" if PRODUCT == "live" else version
            return self.reply(200, f"=== {title} ===\nStable tag: {tag}\n", "text/plain")
        if VARIANT == "catchall":
            return self.reply(200, leak, "text/plain")
        readable = VULN and VARIANT not in ("noleak", "other")
        if PRODUCT == "ghost" and readable and path == "/wp-content/uploads/ghost-exports/wp_ghost_export.json":
            return self.reply(200, EXPORT, "application/json")
        today = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 3 * 86400))
        if PRODUCT == "live":
            if readable and path == f"/wp-content/uploads/vwSupport/logs/{today}.txt":
                return self.reply(200, LOG, "text/plain")
            bundle = "main.a20e6276.js" if VULN else "main.4cea650a.js"
            if path == base + "static/js/" + bundle:
                return self.reply(200, "(function(){})();", "application/javascript")
        if path == "/":
            page = "<html><head>"
            if VARIANT == "asset":
                page += f'<script src="{base}js/justified-image-grid.min.js?ver={version}"></script>'
            if VARIANT == "libs":
                page += f'<script src="{base}js/photoswipe.min.js?ver=4.1.3"></script>'
            return self.reply(200, page + "</head><body>Home</body></html>")
        return self.reply(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
