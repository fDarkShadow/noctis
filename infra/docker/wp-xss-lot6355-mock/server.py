#!/usr/bin/env python3
"""WordPress mock for lot 6355: MOCK_PRODUCT picks tainacan, stripe, tinymce or attach.

MOCK_PREFIX serves the site under a folder. MOCK_VARIANT=other is another product (every
route answers a generic page), readme keeps only the readme. patched mode escapes the
reflected values (tainacan, stripe), has no download.php output for tinymce, and announces
a later release (attach and tinymce have none, so their patched versions are made up).
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")

PLUGINS = {
    "tainacan": ("tainacan", "Tainacan", "1.0.0", "1.0.1"),
    "stripe": ("accept-stripe-payments-using-contact-form-7",
               "Accept Stripe Payments Using Contact Form 7", "3.1", "3.2"),
    "tinymce": ("download-html-tinymce-button", "Download HTML TinyMCE Button", "1.2", "1.3"),
    "attach": ("attachments-handler", "Attachments Handler", "1.1.7", "1.1.8"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlparse(self.path)
        if VARIANT == "other":
            return self._send(200, "<html><title>Welcome</title><body>Another site</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        slug, name, old, new = PLUGINS[PRODUCT]
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            version = old if VULN else new
            tag = "trunk" if PRODUCT == "attach" else version
            return self._send(200, f"=== {name} ===\nStable tag: {tag}\n\n== Changelog ==\n\n"
                                   f"= {version} = \n* Change.\n\n= 1.0 =\n* First.\n", "text/plain")
        if VARIANT == "readme":
            return self._send(404, "Not found")
        if PRODUCT == "tinymce" and path == f"/wp-content/plugins/{slug}/download.php" and form is not None:
            if not VULN:
                return self._send(403, "Forbidden")
            return self._send(200, form.get("content", ""), extra=[
                ("Content-Disposition", "attachment; filename=wordpress-post-2025-01-01-00-00-00.html")])
        if PRODUCT == "tainacan" and path == "/":
            if query.get("rest_route") == "/tainacan/v2/taxonomies":
                return self._send(200, json.dumps([{"status": "publish", "id": 7, "name": "Colors",
                                                    "enabled_post_types": []}], separators=(",", ":")), "application/json")
            if query.get("post_type") == "tainacan-taxonomy" and query.get("p") == "7":
                value = query.get("search", "").replace('"', '\\"')
                if not VULN:
                    value = html.escape(value)
                return self._send(200, '<form id="tainacan-taxonomy-search-field" method="get">'
                                       f'<input type="search" name="search" value="{value}"></form>')
        if PRODUCT == "stripe" and path == "/":
            message = query.get("failure_message", "")
            if not VULN:
                message = html.escape(message)
            block = ('<p style="color: #f00">Something goes wrong! Please try again.<br/>'
                     f': {message}</p>') if message else ""
            if query.get("rest_route") == "/wp/v2/pages":
                return self._send(200, json.dumps([{"link": f"http://wp.invalid{PREFIX}/?page_id=6",
                                                    "content": {"rendered": block}}], separators=(",", ":")).replace("/", "\\/"),
                                  "application/json")
            if query.get("page_id") == "6":
                return self._send(200, f"<html><body>{block}</body></html>")
        return self._send(200 if path == "/" else 404, "<html><body>WordPress</body></html>")

    def do_GET(self):
        self._route(None)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        self._route({k: v[0] for k, v in parse_qs(data).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
