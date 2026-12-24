#!/usr/bin/env python3
"""WordPress-like mock for CVE-2025-53565, 53567, 53572, 53576 and 53578.

The Ghost Kit and WP Easy Contact answers reproduce what a local WordPress returned with the vulnerable and fixed releases.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")  # vuln | patched | other | no-probe | plain | backport | errors
PREFIX = os.environ.get("LOT_PREFIX", "")     # WordPress installed in a subdirectory, e.g. /blog
PRODUCT = os.environ.get("LOT_PRODUCT", "")   # bizrev | ghostkit | easycontact | ovaevents | kipso

# file served, header, vulnerable release, fixed release
FILES = {
    "bizrev": ("/wp-content/plugins/business-reviews-wp/README.txt",
               "=== Widget for Google Reviews === \nStable tag: %s\n", "1.0.15", "1.0.16"),
    "ghostkit": ("/wp-content/plugins/ghostkit/readme.txt",
                 "# Ghost Kit - Page Builder Blocks #\n\n* Stable tag: %s\n", "3.4.1", "3.4.2"),
    "easycontact": ("/wp-content/plugins/wp-easy-contact/readme.txt",
                    "=== Simple Contact Form Plugin for WordPress - WP Easy Contact ===\nStable tag: %s\n", "4.0.1", "4.0.2"),
    "ovaevents": ("/wp-content/plugins/ova-events/readme.txt",
                  "=== OvaTheme Events ===\nStable tag: %s\n", "1.2.8", "1.2.9"),
    "kipso": ("/wp-content/themes/kipso/style.css",
              "/*\nTheme Name: Kipso\nVersion: %s\n*/\n", "1.3.4", "1.3.5"),
}
CRASH = "<p>There has been a critical error on this website.</p>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query, keep_blank_values=True)
        wanted, text, old, new = FILES[PRODUCT]
        if path == wanted:
            if MODE == "other":
                return self._send(200, "=== Some Other Plugin ===\nTheme Name: Other\nStable tag: 1.0.0\nVersion: 1.0.0\n", "text/plain")
            # "backport": the readme still shows the old release, the code is fixed
            return self._send(200, text % (new if MODE == "patched" else old), "text/plain")
        if PRODUCT == "ghostkit":
            route = "/ghostkit/v1/get_template_data/"
            rest = path == "/wp-json" + route and MODE != "plain"
            rest = rest or (path == "/" and query.get("rest_route") == [route])
            if rest and MODE in ("vuln", "patched", "plain", "backport"):
                ident = query.get("id", [""])[0]
                ok = ident.replace("_", "").replace("-", "").isalnum()
                code = "invalid_id" if MODE in ("patched", "backport") and not ok else "no_template_data"
                return self._send(401, '{"error":true,"success":false,"error_code":"%s","response":"x"}' % code,
                                  "application/json")
        if PRODUCT == "easycontact" and path == "/wp-admin/admin-ajax.php":
            if MODE == "errors":  # every AJAX call of this site fails
                return self._send(500, CRASH)
            if MODE in ("vuln", "patched", "backport") and query.get("action") == ["emd_get_widg_pagenum"]:
                parts = query.get("div_id", [""])[0].split("-")
                if MODE == "vuln" and len(parts) > 1:
                    return self._send(500, CRASH)
                return self._send(200, "")
            return self._send(400, "0")
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
