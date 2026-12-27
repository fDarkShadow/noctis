#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2024-32729 / 32777 / 32781 / 32798 / 32816 (LOT4178_APP)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT4178_MODE_VARIANT", "patched") == "vuln"
APP = os.environ.get("LOT4178_APP", "cf")
MODE = os.environ.get("LOT4178_MODE", "")
DIR = os.environ.get("LOT4178_DIR", "")

# app: (slug, readme file, readme title, last affected, first fixed)
APPS = {
    "cf": ("conversational-forms", "readme.txt", "ChatBot Conversational Forms ", "1.1.8", "1.2.0"),
    "bizprint": ("print-google-cloud-print-gcp-woocommerce", "readme.txt",
                 "BizPrint - Print WooCommerce Order Receipts, Invoices, Labels & More.", "4.3.39", "4.5.4"),
    "emailcust": ("email-customizer-for-woocommerce", "readme.txt",
                  "Email Customizer for WooCommerce | Drag and Drop Email Templates Builder", "2.6.0", "2.6.1"),
    "wte": ("wp-travel-engine", "README.txt", "WP Travel Engine - Best Travel Booking WordPress Plugin",
            "5.8.0", "5.8.1"),
    "postgrid": ("post-grid", "readme.txt", "Post Grid, Form Maker, Popup Maker - Combo Blocks", "2.2.78", "2.2.79"),
}
SLUG, README, TITLE, OLD, NEW = APPS[APP]
PREVIEW = ("<html><head>\n<title>Preview - Email Customizer for WooCommerce (Themehigh)</title></head>"
           "<body></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            # The same page for every URL, repeating every marker the feeds look for.
            return self._send(200, f"Error:Wrong Argument\n{PREVIEW}\nStable tag: {OLD}")
        if not url.path.startswith(DIR + "/"):
            return self._send(404, "Not found")
        path = url.path[len(DIR):]
        if path == f"/wp-content/plugins/{SLUG}/{README}" and MODE != "noreadme":
            title = "Some Other Plugin" if MODE == "other" else TITLE
            return self._send(200, f"=== {title} ===\nStable tag: {OLD if VULN else NEW}\n", "text/plain")
        plugin_runs = MODE not in ("other", "readmeonly")
        if path == "/wp-admin/admin-ajax.php":
            if APP == "bizprint" and plugin_runs and VULN and "zprint_location" in query and "zprint_order" in query:
                return self._send(200, "Error:Wrong Argument")
            return self._send(400, "0")
        if path == "/wp-admin/admin-post.php":
            if APP == "emailcust" and plugin_runs and VULN and "preview" in query:
                return self._send(200, PREVIEW)
            return self._send(200, "")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
