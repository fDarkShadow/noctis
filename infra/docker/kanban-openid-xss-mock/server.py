#!/usr/bin/env python3
"""WordPress emulation for the lot 5047 tests (2024 reflected XSS): plugin files and the two reflecting pages."""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from mocklib import serve

VULN = os.environ.get("LOT5047_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# product -> (slug, readme title, vulnerable version, patched version)
PRODUCTS = {
    "seo": ("seo-title-tag", "SEO Title Tag", "3.5.9", "3.6.0"),
    "kanban": ("kanban", "Kanban Boards for WordPress", "2.5.21", "2.5.22"),
    "yoo": ("yoo-slider", "Yoo Slider - Image Slider & Video Slider", "2.1.1", "2.2.0"),
    "openid": ("openid", "OpenID", "3.6.1", "3.6.2"),
    "cf7nl": ("contact-form-7-newsletter", "Contact Form 7 Newsletter", "2.2", "2.3"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, body, code=200):
        self._send(code, f"<!DOCTYPE html><html><body>{body}</body></html>", "text/html; charset=UTF-8")

    def _file(self, path):
        slug, title, vuln_ver, fixed_ver = PRODUCTS[PRODUCT]
        base = f"/wp-content/plugins/{slug}/"
        ver = vuln_ver if VULN else fixed_ver
        if MODE == "other":
            title = "Another Plugin"
        if MODE == "old":
            # releases published under an earlier readme title, or without a changelog file
            old = {"seo": "SEO Title Tag", "kanban": "Kanban for WordPress", "openid": "WP-OpenID",
                   "cf7nl": "Contact Form 7 & Constant Contact"}[PRODUCT]
            ver = {"seo": "3.4.1", "kanban": "2.3.1", "openid": "2.2.0", "cf7nl": "1.1"}[PRODUCT]
            return f"=== {old} ===\nStable tag: {ver}\n" if path == base + "readme.txt" else None
        if PRODUCT == "seo":
            if path == base + "readme.txt":
                return f"=== {title} ===\nStable tag: trunk\n"
            if path == base + "Changelog.txt":
                return f"{ver} - maintenance\n3.5.8 - fixes\n"
            return None
        if path != base + "readme.txt":
            return None
        if PRODUCT == "kanban":
            return f"=== {title} ===\nVersion:            {ver}\nRequires at least:  4.0\n\n== Upgrade Notice ==\n\n= 1.1 =\n"
        if PRODUCT == "cf7nl":
            return f"=== {title} ===\nStable tag: trunk\n\n== Changelog ==\n\n= {ver} (December 29, 2015) =\n"
        return f"=== {title} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n"

    def do_GET(self):
        if MODE == "echo":
            return self._page(unquote(self.path))
        url = urlparse(self.path)
        path = url.path
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        if PRODUCT not in PRODUCTS:
            return self._send(404, "Not found")
        content = self._file(path)
        if content is not None:
            return self._send(200, content)
        query = parse_qs(url.query)
        if MODE not in ("other", "version", "old"):
            if PRODUCT == "kanban" and (path == "/kanban/login" or (path == "/" and query.get("kanban") == ["login"])):
                # WordPress adds slashes to request values, then the template decodes them again
                value = unquote(query.get("redirect", [""])[0].replace("\\", "\\\\").replace('"', '\\"'))
                if not VULN:
                    value = html.escape(value)
                return self._page("<title>Kanban pour Wordpress</title>"
                                  '<link href="/wp-content/plugins/kanban/bootstrap/css/bootstrap.min.css">'
                                  f'<input type="hidden" name="redirect" value="{value}">')
            if PRODUCT == "openid" and path == "/" and query.get("openid") == ["server"]:
                mode = query.get("openid.mode", [""])[0]
                if not VULN:
                    mode = html.escape(mode)
                return self._page("<h1>This is an OpenID Server.</h1><p><strong>Request Error:</strong> "
                                  f"Unrecognized OpenID mode {mode}</p>", 500)
        if path == "/":
            return self._page("home")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
