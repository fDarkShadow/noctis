#!/usr/bin/env python3
"""WordPress-like mock for the lot 6028 CVE-2025 tests (five plugins)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "" | subdir | other (another plugin, plain WordPress) | echo (catch-all echo) | php8
# escaped (the page escapes the keyword while the readme still announces the old version)
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = "/blog" if VARIANT == "subdir" else ""

# product: (slug, readme head, vulnerable version, later version)
READMES = {
    "audit": ("order-audit-log-for-woocommerce", "===  Order Audit Log for WooCommerce  ===", "2.0", "2.1"),
    "hidelogin": ("hide-login", "=== Hide Login+ ===", "3.5.1", "3.5.2"),
    "tscomfort": ("ts-comfort-database", "=== TS Comfort DB ===", "2.0.7", "2.0.8"),
    "media": ("media-category-library", "=== Media Category Library ===", "2.7", "2.8"),
}


def readme():
    _, head, old, new = READMES[PRODUCT]
    version = old if VULN or VARIANT == "escaped" else new
    if PRODUCT == "tscomfort":
        # The real readme carries a WordPress version as its stable tag.
        return ("%s\nRequires at least: 5.6\nStable Tag: 5.6\n\n== Changelog ==\n* %s\n"
                "Fix a message\n\n* 1.0.10\nFix errors\n" % (head, version))
    return "%s\nStable tag: %s\n\n== Changelog ==\n= %s =\n* Fix\n" % (head, version, version)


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
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if VARIANT == "echo":
            return self._send(200, "<html><body>%s</body></html>" % "".join(query.values()))
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if VARIANT == "other":
            if path.endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n* 1.0\n", "text/plain")
            return self._send(200, "<html><body><h1>Blog</h1></body></html>")
        if PRODUCT == "tag" and path == "/wp-content/plugins/tagmaker/TagMakerAdminPanel.php":
            value = query.get("submit", "")
            if not VULN:
                value = html.escape(value)
            return self._send(200, '<div id="message"><a href="http://thinkdeep.me/tagmaker">home</a></div>'
                                   '<form id="act" method="post"><input type="number" name="startid" value="0" />'
                                   '</form>\n\t\t%s' % value)
        if PRODUCT == "media" and path == "/" and query.get("mediacat_library") == "1":
            if VARIANT == "php8":
                return self._send(200, '<html><body class="mediacatlib"><main id="main" class="site-main">\n')
            # WordPress adds slashes to request values before the plugin prints them.
            value = query.get("keyword", "").replace("\\", "\\\\").replace('"', '\\"')
            if not VULN or VARIANT == "escaped":
                value = html.escape(value)
            return self._send(200, '<body class="mediacatlib"><form id="mediacat-library-search-form" method="post">'
                                   '<input type="text" name="keyword" id="keyword" value="%s"></form>' % value)
        if PRODUCT in READMES and path == "/wp-content/plugins/%s/readme.txt" % READMES[PRODUCT][0]:
            return self._send(200, readme(), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
