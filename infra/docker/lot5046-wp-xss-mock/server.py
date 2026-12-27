#!/usr/bin/env python3
"""WordPress readme / home page emulation for the lot 5046 tests (2024 reflected XSS CVEs)."""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("LOT5046_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# product -> (slug, readme file, readme title, vulnerable stable tag, patched stable tag)
PRODUCTS = {
    "ppl": ("post-plugin-library", "readme.txt", "Post-Plugin Library", "2.6.2.1", "2.6.3"),
    "pagemash": ("pagemash", "README.txt", "pageMash > Page Management", "1.3.0", "1.3.1"),
    "dap": ("down-as-pdf", "readme.txt", "Hacklog Down As PDF", "2.3.6", "2.3.7"),
    "cfbe": ("custom-field-bulk-editor", "readme.txt", "Custom Field Bulk Editor", "1.9.1", "1.9.2"),
    "comic": ("comic-easel", "readme.txt", "Comic Easel", "1.15", "1.16"),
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

    def _home(self, slug, tag, query):
        referer = parse_qs(query).get("_wp_http_referer", [""])[0]
        if MODE == "echo":
            # A catch-all page that reflects everything but runs no Comic Easel.
            return f'<html><head><meta name="Referrer" content="{referer}" /></head></html>'
        head = ""
        if PRODUCT == "comic" and MODE not in ("other", "readme"):
            # WordPress adds backslashes to quotes in the request before plugins read it.
            slashed = referer.replace("\\", "\\\\").replace('"', '\\"')
            shown = slashed if VULN and MODE not in ("version", "meta") else html.escape(slashed)
            head = (f'<meta name="Comic-Easel" content="{tag}" />\r\n'
                    f'<meta name="Referrer" content="{shown}" />\r\n')
        return f"<html><head>{head}</head></html>"

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path
        if MODE == "subdir":
            path = path[len("/blog"):] if path.startswith("/blog/") else None
        if PRODUCT not in PRODUCTS or path is None:
            return self._send(404, "Not found")
        slug, readme, title, vuln_tag, fixed_tag = PRODUCTS[PRODUCT]
        tag = vuln_tag if VULN else fixed_tag
        if path == f"/wp-content/plugins/{slug}/{readme}" and MODE not in ("meta", "echo"):
            if MODE == "other":
                return self._send(200, f"=== Another Plugin ===\nStable tag: {vuln_tag}\n")
            return self._send(200, f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n= {tag} =\n")
        if path == "/":
            return self._send(200, self._home(slug, tag, url.query), "text/html; charset=UTF-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
