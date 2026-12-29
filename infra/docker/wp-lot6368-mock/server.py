#!/usr/bin/env python3
"""WordPress mock for the lot 6368 plugin tests (CVE-2025-2482 / 2483 / 2484).

MOCK_PRODUCT: gotcha | gift | mvob. MOCK_VARIANT: "" | noreflect | other. MOCK_PREFIX: WordPress subfolder.
The patched image serves a fixed release (no plugin has one on wordpress.org: the version is invented).
"""
import json
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "gift")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PLUGINS = {
    "gotcha": ("gotcha-gesture-based-captcha", "Gotcha | Gesture-based Captcha", "1.0.2", "1.1.0"),
    "gift": ("gift-certificate-creator", "Gift Certificate Creator", "1.3", "1.4"),
    "mvob": ("multi-video-box", "Multi Video Box", "1.5.2", "1.6.0"),
}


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
        query = parse_qs(url.query, keep_blank_values=True)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, title, vulnerable, fixed = PLUGINS[PRODUCT]
        if VARIANT == "other":
            slug, title = "other-plugin", "Other Plugin"
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            version = vulnerable if VULN else fixed
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if PRODUCT != "gift" or VARIANT == "other":
            return self._send(404, "Not found")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            host = self.headers.get("Host", "localhost")
            links = [] if VARIANT == "noreflect" else [{"link": f"http://{host}{PREFIX}/?page_id=4"}]
            return self._send(200, json.dumps(links), "application/json")
        if path == "/" and query.get("page_id") == ["4"] and VARIANT != "noreflect":
            value = query.get("receip_address", [""])[0]
            # WordPress slashes quotes; the fixed release escapes the value.
            value = value.replace('"', '\\"') if VULN else escape(value)
            return self._send(200, f'<form method="post" name="gc_form" action="">'
                                   f'<textarea name="receip_address" value="{value}"></textarea></form>')
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
