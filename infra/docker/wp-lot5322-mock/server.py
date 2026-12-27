#!/usr/bin/env python3
"""Mock for CVE-2024-1044, -10486, -10535 and -10544 (LOT_PRODUCT picks the plugin)."""
import os
import re
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT5322_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# "other": readme of another plugin; "echo": every request answers 200 repeating the path;
# "nolog": no debug log was written; "catchall": every log name answers as a text file
VARIANT = os.environ.get("LOT_VARIANT", "")
PREFIX = os.environ.get("LOT_PREFIX", "")

PLUGINS = {
    # product: (slug, readme title, vulnerable, fixed)
    "reviews": ("customer-reviews-woocommerce", "Customer Reviews for WooCommerce", "5.38.12", "5.39.0"),
    "google": ("google-listings-and-ads", "Google for WooCommerce", "2.8.6", "2.8.7"),
    "video": ("video-wc-gallery", "Video Gallery for WooCommerce", "1.31", "1.32"),
    "fraud": ("woo-manage-fraud-orders", "Woo Manage Fraud Orders", "2.6.1", "2.6.2"),
}
PHPINFO = ("================= PHP GENERAL INFORMATION\n<table><tr><td><h1>PHP Version 8.1.2</h1></td></tr></table>\n"
           "================= PHP EXTENSION INFORMATION\nThe PHP Extension grpc is not installed\n"
           "The PHP Extension protobuf is not installed\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _path(self):
        path = urlsplit(self.path).path
        return path[len(PREFIX):] if path.startswith(PREFIX) else None

    def do_GET(self):
        path = self._path()
        if VARIANT == "echo":
            return self._send(200, f"<html><body>{self.path}</body></html>")
        if path is None or PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, title, vuln, fixed = PLUGINS[PRODUCT]
        version = vuln if VULN else fixed
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            if VARIANT == "other":
                title, version = "Some Other Plugin", "1.0"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\nDescription.\n", "text/plain")
        script = f"/wp-content/plugins/{slug}/vendor/googleads/google-ads-php/scripts/print_php_information.php"
        if PRODUCT == "google" and VULN and VARIANT != "other" and path == script:
            return self._send(200, PHPINFO)
        log = re.fullmatch(r"/wp-content/uploads/wmfo-logs/(\d{4}-\d\d-\d\d)-wmfo\.txt", path)
        if PRODUCT == "fraud" and log:
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            if VARIANT == "catchall" or (VULN and VARIANT != "nolog" and log.group(1) == today):
                return self._send(200, "----------start------------\n", "text/plain")
        return self._send(404, "Not found")

    do_HEAD = do_GET

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        if VARIANT == "echo":
            return self._send(200, f"<html><body>{self.path}</body></html>")
        if (PRODUCT == "video" and self._path() == "/wp-admin/admin-ajax.php"
                and form.get("action") == ["remove_unused_thumbnails"] and form.get("files_for_del") == [""]):
            if VULN and VARIANT != "other":
                return self._send(200, '{"success":true,"data":{"count_delete":null,"deleted_file":null}}',
                                  "application/json")
            return self._send(403, "-1")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
