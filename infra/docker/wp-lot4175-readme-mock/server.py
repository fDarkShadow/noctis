#!/usr/bin/env python3
# Mock for the Cryptocurrency Widgets For Elementor (CVE-2024-53739), Kali Forms (CVE-2024-22305), Layouts for
# Elementor (CVE-2024-30533) and Total Upkeep (CVE-2024-24869) tests. LOT_PRODUCT picks the plugin, LOT_MODE the
# build, LOT_VARIANT an edge case: other (another plugin's readme), old (Total Upkeep 1.14.9), legacy (1.11.8, readme titled BoldGrid Backup), catchall (every
# other path answers an empty 200), denied (the command-line script answers 403).
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "crypto")
VARIANT = os.environ.get("LOT_VARIANT", "")

# product -> (slug, readme name, readme title, vulnerable, fixed)
PLUGINS = {
    "crypto": ("cryptocurrency-widgets-for-elementor", "readme.txt",
               "Cryptocurrency Widgets For Elementor", "1.6.4", "1.6.5"),
    "kali": ("kali-forms", "README.txt",
             "Contact Form builder with drag & drop for WordPress - Kali Forms ", "2.3.36", "2.3.37"),
    "layouts": ("layouts-for-elementor", "readme.txt", "Layouts for Elementor", "1.7", "1.8"),
    "upkeep": ("boldgrid-backup", "readme.txt",
               "Total Upkeep \u2013 WordPress Backup Plugin plus Restore & Migrate by BoldGrid", "1.15.8", "1.15.9"),
}
NOT_CLI = ("<br />\n<b>Fatal error</b>:  Uncaught Exception: This script must be run from the command line. "
           "in /var/www/html/wp-content/plugins/boldgrid-backup/cli/bgbkup-cli.php:43\n")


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
        slug, readme, title, vulnerable, fixed = PLUGINS[PRODUCT]
        version = vulnerable if VULN else fixed
        if VARIANT == "old":
            version = "1.14.9"
        if VARIANT == "legacy":
            title, version = "BoldGrid Backup", "1.11.8"
        base = f"/wp-content/plugins/{slug}/"
        if path == base + readme:
            if VARIANT == "other":
                title = "Another Plugin"
            return self.reply(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "upkeep" and path == base + "cli/bgbkup-cli.php":
            if VARIANT == "denied":
                return self.reply(403, "Forbidden")
            return self.reply(200, "" if VULN else NOT_CLI)
        if VARIANT == "catchall":
            return self.reply(200, "")
        if path == "/":
            return self.reply(200, "<html><body>Home</body></html>")
        return self.reply(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
