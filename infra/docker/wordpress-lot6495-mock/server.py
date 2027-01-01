#!/usr/bin/env python3
"""Lot 6495: Sliced Invoices, GDPR Cookie Notice and The Business (version files), Ship Per Product (anonymous AJAX)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# <state>-<product>: state is vuln | patched | other (another product) | catchall (answers "0" to every action)
STATE, _, PRODUCT = os.environ.get("LOT6495_MODE", "patched-").partition("-")

# product: (path, template, product name, newest affected release, later release)
FILES = {
    "sliced": ("/wp-content/plugins/sliced-invoices/README.txt",
               "=== %s - WordPress Invoice Plugin ===\nStable tag: %s\n", "Sliced Invoices", "3.10.1", "3.10.2"),
    "gdpr": ("/wp-content/plugins/gdpr-cookie-notice/readme.txt",
             "=== %s ===\nStable tag: %s\n", "GDPR Cookie Notice", "1.2.0", "2.0.0"),
    "nrgbusiness": ("/wp-content/themes/nrgbusiness/style.css",
                    "/*\r\nTheme Name: %s\r\nAuthor: ThemeTon\r\nVersion: %s\r\n*/\r\n", "The Business", "1.6.1", "1.6.2"),
}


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
        if PRODUCT in FILES:
            path, template, name, old, new = FILES[PRODUCT]
            if self.path == path:
                if STATE == "other":
                    name = "Another " + name if PRODUCT != "nrgbusiness" else name + " Child"
                return self._send(200, template % (name, new if STATE == "patched" else old), "text/plain")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if PRODUCT != "ship" or self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        # admin-ajax.php: "0" with 200 when a handler ran, "0" with 400 when none is registered.
        # "patched" is a site where the handler is not offered to anonymous visitors (WooCommerce off).
        registered = STATE == "vuln" and form.get("action") == ["ced_pbs_delete_rows"]
        self._send(200 if registered or STATE == "catchall" else 400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
