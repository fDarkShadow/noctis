#!/usr/bin/env python3
"""WordPress-like mock for the lot 5409 plugin tests (WPCasa, ARForms, Gou, Vimeography, PixProof).

MOCK_PRODUCT selects the plugin, MOCK_MODE the release (vuln or patched), MOCK_CASE a variant:
subdir (WordPress under /blog), unclear (the plugin request gets no usable answer), backport (old
release announced but the request behaves as fixed), inactive (files present, plugin disabled),
noreadme (readme removed), htmlerrors (PHP html_errors=On), other (another plugin behind the same paths).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "wpcasa")
VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
CASE = os.environ.get("MOCK_CASE", "")
ROOT = "/blog" if CASE == "subdir" else ""

# product: (slug, readme title, affected release, fixed release)
PLUGINS = {
    "wpcasa": ("wpcasa", "WPCasa", "1.2.13", "1.3.0"),
    "arforms": ("arforms-form-builder", "Contact Form, Survey, Quiz & Popup Form Builder - ARForms", "1.7.1", "1.7.2"),
    "gou": ("gou-wc-account-tabs", "Gou Manage My Account Menu - User Roles", "1.0.1.8", "1.0.1.9"),
    "vimeography": ("vimeography", "Vimeography: Vimeo Video Gallery WordPress Plugin", "2.4.4", "2.4.5"),
    "pixproof": ("pixproof", "PixProof - Easy Photo Proofing for Photographers", "2.0.1", "2.0.2"),
}
SLUG, TITLE, OLD, NEW = PLUGINS[PRODUCT]
README = f"/wp-content/plugins/{SLUG}/readme.txt"
EXAMPLE = "/wp-content/plugins/vimeography/vendor/vimeo/vimeo-api/example/index.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _home(self):
        asset = "" if CASE in ("inactive", "other") else (
            '<script src="/wp-content/plugins/wpcasa/assets/js/wpsight-listings-search.js"></script>')
        self._send(200, f"<html><head><title>Agency</title>{asset}</head><body>Home</body></html>")

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(ROOT):
            return self._send(404, "Not found")
        path = url.path[len(ROOT):] or "/"
        query = parse_qs(url.query)
        fixed = not VULN or CASE == "backport"
        if path == README and CASE != "noreadme":
            title = "Another Plugin" if CASE == "other" else TITLE
            version = OLD if VULN else NEW
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "vimeography" and path == EXAMPLE and CASE != "other":
            if CASE == "unclear":
                return self._send(403, "Forbidden")
            if fixed:
                return self._send(500, "")
            config = f"/var/www/html{ROOT}/wp-content/plugins/vimeography/vendor/vimeo/vimeo-api/example/config.json"
            quote = "&quot;" if CASE == "htmlerrors" else '"'
            return self._send(200, "<br />\nFatal error: Uncaught Exception: We could not locate your client id or "
                                   f"client secret in {quote}{config}{quote}. Please create one")
        if path == "/" and "print" in query and PRODUCT == "wpcasa":
            if CASE in ("unclear", "inactive", "other"):
                return self._home()
            if fixed:
                return self._send(200, "<h2>This listing is </h2>")
            return self._send(200, '<html><body class="print"><div class="listing-print-title"><h1></h1></div></body></html>')
        if path == "/wp-admin/admin-ajax.php" and PRODUCT == "pixproof":
            if query.get("action") == ["pixproof_zip_file_url"] and query.get("gallery_id") == ["0"]:
                return self._ajax('{"success":false,"data":"No gallery data."}', fixed)
            return self._send(400, "0")
        if path == "/":
            return self._home()
        self._send(404, "Not found")

    def _ajax(self, answer, fixed):
        if CASE == "unclear":
            return self._send(403, "Forbidden")
        if fixed or CASE in ("inactive", "other"):
            return self._send(400, "0")
        self._send(200, answer, "application/json; charset=UTF-8")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if (PRODUCT == "gou" and self.path == ROOT + "/wp-admin/admin-ajax.php"
                and form.get("action") == ["gwat_delete_endpoints"] and "menu_id" not in form):
            return self._ajax("[]", not VULN)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
