#!/usr/bin/env python3
"""WordPress mock for the Download Manager, WPCS, Logo Slider and AbcSubmit feeds (MOCK_PRODUCT).

MOCK_MODE: vuln | patched | other (WordPress without the plugin) | catchall (echoes every request)
           | blocked (dynamic requests refused, readme only) | backport (fixed code, old readme)
           | legacy (older affected release) | inactive (files present, plugin disabled).
MOCK_PREFIX mounts WordPress under a sub-directory.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "download-manager")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# product: (slug, readme title, affected version, fixed version)
PRODUCTS = {
    "download-manager": ("download-manager", "Download Manager", "3.3.40", "3.3.41"),
    "wpcs": ("currency-switcher", "WPCS - WordPress Currency Switcher Professional", "1.2.0.4", "1.2.0.5"),
    "logo-slider": ("gs-logo-slider", "Logo Slider - Logo Showcase, Logo Carousel", "3.7.3", "3.7.4"),
    "abcsubmit": ("abcsubmit", "Create custom forms for WordPress with a smart form plugin", "1.2.4", "1.2.5"),
}
# WPCS 1.2.0.4 renders the escaped [[tag]] form, older releases the plain one
ESCAPED = re.compile(r"\[\[caption width=\d+ caption=(\w+)\]")
LEGACY = {"wpcs": ("1.2.0.3", PRODUCTS["wpcs"][1]), "abcsubmit": ("1.2.1", "Forms by AbcSubmit")}
CAPTION = re.compile(r"\](?:\[caption width=\d+ caption=(\w+)\])")


def figure(text):
    return f'<figure class="wp-caption alignnone">x<figcaption class="wp-caption-text">{text}</figcaption></figure>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace")) if length else {}
        if MODE == "catchall":
            echo = html.escape(unquote(self.path) + str(form))
            return self._send(200, f"<html>Download Manager WPCS Logo Slider wp-caption-text success {echo}</html>")
        if PREFIX:
            if not path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            path = path[len(PREFIX):]
        slug, title, old, new = PRODUCTS[PRODUCT]
        installed = MODE not in ("other", "inactive")
        vulnerable = MODE == "vuln"

        if path == f"/wp-content/plugins/{slug}/readme.txt" and MODE != "other":
            version = new if MODE == "patched" else old
            if MODE == "legacy":
                version, title = LEGACY.get(PRODUCT, (version, title))
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")

        if path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            action = (query.get("action") or form.get("action") or [""])[0]
            if installed and PRODUCT == "download-manager" and action == "updatePassword":
                # 3.3.40 ignores a request without the nonce field; 3.3.41 refuses the empty password
                if vulnerable:
                    return self._send(200, "0")
                return self._send(200, '{"success":false,"message":"Password cannot be empty."}', "application/json")
            if installed and PRODUCT == "wpcs" and action == "wpcs_rates_current_currency":
                body = '<div class="wpcs_rates_shortcode"></div>'
                pattern = CAPTION if MODE == "legacy" else ESCAPED
                m = pattern.search(form.get("exclude", [""])[0])
                if MODE in ("vuln", "legacy") and m:
                    body += figure(m.group(1)) + '" precision="2" current_currency="USD"]'
                return self._send(200, body)
            return self._send(400, "0")

        if path == "/" and installed and PRODUCT == "logo-slider" and "gslogo_shortcode_preview" in query:
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            m = CAPTION.search(query["gslogo_shortcode_preview"][0])
            found = figure(m.group(1)) + '"]' if vulnerable and m else ""
            return self._send(200, f'<div class="gs-shortcode-preview--wrapper">No shortcode ID found{found}</div>')

        if path == "/":
            return self._send(200, "<html><body>A WordPress site</body></html>")
        return self._send(404, "Not found")

    do_GET = do_POST = _route


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
