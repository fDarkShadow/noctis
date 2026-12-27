#!/usr/bin/env python3
"""WordPress emulation for the lot 5086 reflected XSS tests (WP Compress, NEX-Forms)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5086_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# product -> (slug, readme title, vulnerable stable tag, patched stable tag)
PRODUCTS = {
    "wpcompress": ("wp-compress-image-optimizer", "WP Compress - Instant Performance & Speed Optimization", "6.30.03", "6.30.04"),
    "nexforms": ("nex-forms-express-wp-form-builder", "NEX-Forms - Ultimate Form Builder", "8.7.3", "8.7.4"),
}


def slashed(value):
    """WordPress adds backslashes to quotes in the request before plugins read it."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def strip_tags(value):
    return re.sub(r"<[^>]*>", "", value)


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

    def _wpcompress(self, query):
        value = query.get("custom_server", [""])[0]
        if MODE == "cdn-off" or query.get("dbg") != ["direct"] or not value:
            return "<html><head></head><body>home</body></html>"
        shown = slashed(value if VULN else strip_tags(value))
        return f'<html><head><link rel="dns-prefetch" href="//{shown}" /></head></html>'

    def _nexforms(self, query):
        if query.get("page_id") != ["5"]:
            return "<html><body>home</body></html>"
        hidden = '<input type="hidden" name="nex_forms_Id" value="1">'
        value = query.get("nf_entry_id", [""])[0]
        if value:
            shown = slashed(strip_tags(value)) if VULN else re.sub(r"[^a-z0-9_-]", "", value.lower())
            hidden += f'<input type="hidden" name="nf_entry_redirect_id" value="{shown}">'
        return f"<html><body><form>{hidden}</form></body></html>"

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        slug, title, vuln_tag, fixed_tag = PRODUCTS[PRODUCT]
        if MODE == "echo":
            # A catch-all page that reflects everything but runs no plugin.
            value = slashed(next(iter(query.get("custom_server") or query.get("nf_entry_id") or []), ""))
            return self._send(200, f'<link rel="dns-prefetch" href="//{value}" />'
                                   f'<input name="nf_entry_redirect_id" value="{value}">')
        if url.path == f"/wp-content/plugins/{slug}/readme.txt":
            name = "Another Plugin" if MODE == "other" else title
            tag = vuln_tag if VULN else fixed_tag
            return self._send(200, f"=== {name} ===\nStable tag: {tag}\n\n== Changelog ==\n= {tag} =\n* release\n",
                              "text/plain; charset=utf-8")
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        if url.path == "/index.php" and "rest_route" in query:
            posts = []
            if PRODUCT == "nexforms" and MODE != "noform" and query["rest_route"] == ["/wp/v2/pages"]:
                host = self.headers.get("Host", "localhost")
                posts = [{"link": f"http://{host}/?page_id=5",
                          "content": {"rendered": '<input type="hidden" name="nex_forms_Id" value="1">'}}]
            # PHP's json_encode escapes slashes.
            return self._send(200, json.dumps(posts, separators=(",", ":")).replace("/", "\\/"),
                              "application/json")
        if url.path == "/":
            return self._send(200, getattr(self, "_" + PRODUCT)(query))
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
