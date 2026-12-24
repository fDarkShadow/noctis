#!/usr/bin/env python3
"""Document Embedder (CVE-2025-12384) mock.

vuln (2.0.0): pages with the library block print the token, and admin-ajax lists the libraries anonymously.
patched (2.0.1): admin-ajax answers 0. LOT_VARIANT: search (the block is only on a page found by the REST search),
noblock (no page holds the block: version only), other (another product under the same paths)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")
NONCE = "5572dd4292"
README = "/wp-content/plugins/document-emberdder/readme.txt"


def block(host):
    return ('<html><body><div class="wp-block-bpldl-document-library"></div><script id="x">var bpldlData = '
            '{"ajax_url":"http:\\/\\/%s\\/wp-admin\\/admin-ajax.php","nonce":"%s"};</script></body></html>') % (host, NONCE)


def route(path, query):
    if VARIANT == "other":
        if path == README:
            return 200, "=== Another Plugin ===\nStable tag: 1.0.0\n", "text/plain"
        return 404, "Not found", "text/html"
    if path == README:
        ver = "2.0.0" if VULN else "2.0.1"
        return 200, "=== Document Embedder \u2013 Embed PDFs ===\nStable tag: %s\n" % ver, "text/plain"
    if VARIANT != "noblock":
        if path == "/" and "rest_route" not in query:
            return 200, block("mock.invalid") if VARIANT != "search" else "<html>home</html>", "text/html"
        if path == "/docs/":
            return 200, block("mock.invalid"), "text/html"
        if VARIANT == "search" and query.get("rest_route") == "/wp/v2/pages" and query.get("search") == "bpldl":
            return 200, '[{"link":"http:\\/\\/mock.invalid\\/docs\\/"}]', "application/json"
    if path == "/wp-admin/admin-ajax.php" and query.get("action") == "bplde_get_all":
        if VULN and query.get("nonce") == NONCE:
            return 200, '{"success":true,"data":[{"id":11,"title":"Library","settings":{}}]}', "application/json"
        return 400, "0", "text/html"
    return 404, "Not found", "text/html"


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
        url = urlsplit(self.path)
        code, body, ct = route(url.path, {k: v[0] for k, v in parse_qs(url.query).items()})
        self._send(code, body, ct)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
