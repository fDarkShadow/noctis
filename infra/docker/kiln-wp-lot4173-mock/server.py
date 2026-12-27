#!/usr/bin/env python3
"""Lot 4173 WordPress mock. LOT_PRODUCT picks the plugin, LOT_MODE vuln|patched, LOT_VARIANT a special case."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")

# product: (folder, readme file, readme name, script, vulnerable version, fixed version)
PLUGINS = {
    "wishlist": ("wishlist-member-x", "readme.txt", "WishList Member X", "wishlist.min.js", "3.26.6", "3.26.7"),
    "woffice": ("woffice-core", "readme.txt", "Woffice Core", "woffice-core.min.js", "5.4.8", "5.4.9"),
    "sendgrid": ("wp-sendgrid-mailer", "Readme.txt", "SendGrid for WordPress", "admin-custom.js", "1.4", "1.5"),
    "mailster": ("mailster", "readme.txt", "Mailster - Email Newsletter Plugin for WordPress", "form.js", "4.0.6", "4.0.7"),
    "banner": ("banner-system", "readme.txt", "Banner System", "frontend-banner-system.js", "1.0.0", "1.0.1"),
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

    def _handle(self, form):
        if VARIANT == "other":
            return self._send(200, "<html><title>Blog</title></html>")
        folder, readme, name, script, old, new = PLUGINS[PRODUCT]
        version = old if VULN else new
        path = urlsplit(self.path).path
        if path == f"/wp-content/plugins/{folder}/{readme}":
            if VARIANT in ("assets", "libs", "wpver"):
                return self._send(404, "Not found")
            if VARIANT == "tester":
                return self._send(200, "=== Mailster WordPress Newsletter Plugin ===\nStable tag: 2.0.3\n\n"
                                       "Free WordPress compatibility tester for Mailster.\n", "text/plain")
            return self._send(200, f"=== {name} ===\nStable tag: {version}\n", "text/plain")
        if path == "/":
            base = f"/wp-content/plugins/{folder}/assets/js"
            src = f"{base}/select2.min.js?ver=3.5.4" if VARIANT == "libs" else f"{base}/{script}?ver={version}"
            if VARIANT == "tester":
                src = "/wp-includes/js/jquery/jquery.js?ver=3.7.1"
            core = f'<script src="/wp-includes/js/wp-embed.min.js?ver={version}"></script>' if VARIANT == "wpver" else ""
            return self._send(200, f'<html><script src="{src}"></script>{core}</html>')
        if PRODUCT == "banner" and path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            # the real 1.0.0 answers its public action with an empty 200 when no field is sent
            if VARIANT == "blocked":
                return self._send(403, "Forbidden")
            if form.get("action") == ["form_banner_system"] and VARIANT != "inactive":
                return self._send(200, "") if VULN else self._send(403, "-1")
            return self._send(400, "0")
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self._handle(parse_qs(self.rfile.read(length).decode("latin-1")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
