#!/usr/bin/env python3
"""WordPress mock for Contact Form 7 Math Captcha (cf7m), the Phlox theme (phlox) and KBucket (kb)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "cf7m")
# vuln | patched | other (site without the product) | echo (every page repeats the request, escaped)
# noreadme | versiononly (the probed page is unavailable) | inactive (plugin installed but not active)
# nonce (CF7 3.0.0: empty 200 without a nonce) | escaped (the page is fixed, the files still say the old release)
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# a second WordPress without the product at the web root
BARE_ROOT = os.environ.get("MOCK_BARE_ROOT") == "1"
CF7 = "ds-cf7-math-captcha"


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

    def _route(self, form):
        url = urlsplit(self.path)
        if BARE_ROOT and url.path == "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if MODE == "echo":
            return self._send(200, "<p>" + html.escape(unquote_plus(self.path)) + "</p><p>" + html.escape(str(form)) + "</p>")
        if MODE != "other":
            page = getattr(self, "_" + PRODUCT)(path, url.query, form)
            if page:
                return self._send(*page)
        if path == "/":
            return self._send(200, "<html><body>A site</body></html>")
        return self._send(404, "Not found")

    def _cf7m(self, path, query, form):
        version = {"patched": "3.0.1", "nonce": "3.0.0"}.get(MODE, "2.0.1")
        if path == f"/wp-content/plugins/{CF7}/readme.txt" and MODE != "noreadme":
            return (200, f"=== Contact Form 7 Math Captcha===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n",
                    "text/plain")
        if path == "/wp-admin/admin-ajax.php" and form.get("action") == ["dscf7_refreshcaptcha"]:
            if MODE == "inactive":
                return 400, "0"
            if MODE == "versiononly":
                return 403, "Forbidden"
            if MODE == "nonce":
                return 200, ""
            tag = form.get("tagname", [""])[0]
            if MODE in ("patched", "escaped"):
                # sanitize_text_field strips tags
                tag = ""
            return 200, f'<input name="dscf7_hidden_val1-{tag}" id="dscf7_hidden_val1-{tag}" type="hidden" value="4" />'

    def _phlox(self, path, query, form):
        version = "5.16.5" if MODE == "patched" else "5.16.4"
        if path == "/wp-content/themes/phlox-pro/style.css" and MODE != "noreadme":
            return 200, f"/* ===\nTheme Name: PHLOX Pro\nAuthor: averta\nVersion: {version}\n=== */\n", "text/css"
        if path == "/" and query.startswith("s=") and MODE != "versiononly":
            # add_query_arg keeps decoded parameter names; esc_url (the fix) drops < and > and encodes quotes
            extra = "&".join(unquote_plus(part) for part in query.split("&"))
            if MODE in ("patched", "escaped"):
                extra = extra.replace("<", "").replace(">", "").replace("'", "&#039;").replace("&", "&#038;")
            return 200, ('<html><link href="/wp-content/themes/phlox-pro/css/base.css"><body>'
                         f"<span class='aux-show-all-results'><a href='/?{extra}&post_type=page'>"
                         "Show All Pages Results</a></span></body></html>")

    def _kb(self, path, query, form):
        version = "4.1.5" if MODE == "patched" else "4.1.1"
        if path == "/kbucket/":
            base = PREFIX + "/wp-content/plugins/kbucket"
            return 200, (f"<html><head><link rel='stylesheet' id='kbucket-css-css' href='{base}/css/kbucket-style.css?ver={version}' "
                         f"media='all' /><script src='{base}/js/change-thumbnail.js?ver=1.1'></script></head></html>")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
