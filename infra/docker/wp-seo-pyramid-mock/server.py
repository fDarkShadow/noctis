#!/usr/bin/env python3
"""SEO Pyramid content analysis script (CVE-2025-53427).

WSP_MODE: vuln (1.10.0, imgWalt[] printed unescaped), blocked (1.10.0, direct PHP refused) or patched (2.0.0, the
script fails). WSP_PREFIX is the WordPress sub-directory, WSP_README=0 hides the readme, WSP_CATCH_ALL=1 is another
server that echoes the decoded query on every path.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("WSP_MODE", "patched")
PREFIX = os.environ.get("WSP_PREFIX", "")
README = os.environ.get("WSP_README", "1") == "1"
CATCH_ALL = os.environ.get("WSP_CATCH_ALL") == "1"
BASE = PREFIX + "/wp-content/plugins/seo-pyramid"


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

    def do_GET(self):
        url = urlsplit(self.path)
        params = parse_qs(url.query)
        if CATCH_ALL:
            self._send(200, "<html><body>You asked for " + unquote_plus(url.query) + "</body></html>")
        elif url.path == BASE + "/readme.txt" and README:
            version = "2.0.0" if MODE == "patched" else "1.10.0"
            self._send(200, f"=== SEO Pyramid ===\nContributors: x\nStable tag: {version}\n", "text/plain")
        elif url.path == BASE + "/builders/seo_pyramid_analyzer.php" and MODE == "vuln":
            page = '<h2 class="meta-analysis">\n  Content Analysis</h2>\n'
            total = params.get("contentImagesTotal", ["0"])[0]
            missing = params.get("imagesWithoutAltTag", ["0"])[0]
            if "analyzer" in params and total > "0" and missing > "0":
                page += '<ul><li class="bad"><div class="seo-pyramid-imgwalt">\n'
                page += "".join(f"<a>{v}</a>" for v in params.get("imgWalt[]", [])) + "</div></li></ul>\n"
            self._send(200, page)
        elif url.path == BASE + "/builders/seo_pyramid_analyzer.php":
            self._send(500 if MODE == "patched" else 403, "<p>There has been a critical error on this website.</p>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
