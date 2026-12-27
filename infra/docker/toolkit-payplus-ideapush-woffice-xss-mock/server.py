#!/usr/bin/env python3
"""Lot 5066 WordPress mock. LOT_PRODUCT picks the product, LOT_MODE vuln|patched, LOT_VARIANT a special case."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")

# product: (folder, readme title, script, vulnerable version, fixed version)
PLUGINS = {
    "toolkitpro": ("uncanny-toolkit-pro", "Uncanny Toolkit Pro for LearnDash", "bundle.min.js", "4.1.4", "4.1.4.1"),
    "payplus": ("payplus-payment-gateway", "PayPlus Payment Gateway", "front.js", "6.6.8", "6.6.9"),
    "ideapush": ("ideapush", "IdeaPush", "ideapush.js", "8.65", "8.66"),
    "woffice": ("woffice-core", "Woffice Core", "woffice-core.min.js", "5.4.8", "5.4.9"),
}
THEME = "/wp-content/themes/woffice/style.css"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "other":
            return self._send(200, "<html><title>Blog</title></html>")
        if PRODUCT == "wofficetheme":
            if path == THEME:
                version = "5.4.8" if VULN else "5.4.9"
                return self._send(200, f"/*\nTheme Name: Woffice\nVersion: {version}\n*/\n", "text/css")
            return self._send(404, "Not found")
        folder, name, script, old, new = PLUGINS[PRODUCT]
        version = old if VULN else new
        if path == f"/wp-content/plugins/{folder}/readme.txt":
            if VARIANT in ("assets", "libs", "wpver"):
                return self._send(404, "Not found")
            # IdeaPush writes its header fields as a bullet list
            tag = f"* Stable tag: {version}" if PRODUCT == "ideapush" else f"Stable tag: {version}"
            return self._send(200, f"=== {name} ===\n{tag}\n", "text/plain")
        if path == "/":
            base = f"/wp-content/plugins/{folder}/assets/js"
            src = f"{base}/select2.min.js?ver=3.5.4" if VARIANT == "libs" else f"{base}/{script}?ver={version}"
            core = f'<script src="/wp-includes/js/wp-embed.min.js?ver={version}"></script>' if VARIANT == "wpver" else ""
            return self._send(200, f'<html><script src="{src}"></script>{core}</html>')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
