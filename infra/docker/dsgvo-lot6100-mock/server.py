#!/usr/bin/env python3
"""WordPress mock for lot 6100: EU DSGVO Helper video placeholder page and plugin readme files."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "": the real product; "subdir": installed under /blog; "other": another product answering the same paths;
# "catchall": one page for every path, echoing the request
VARIANT = os.environ.get("MOCK_VARIANT", "")

# title, affected (stable tag line, changelog line), later release (stable tag line, changelog line)
READMES = {
    "essential-wp-real-estate": ("Essential WP Real Estate",
        ("Stable tag: 1.1.3", "= 1.1.3 ="), ("Stable tag: 1.1.4", "= 1.1.4 =")),
    "custom-users-order": ("Custom Users Order ",
        ("Stable tag: 4.5", "= v4.1 ="), ("Stable tag: 4.5", "= v4.3 =")),
    "wpfilesearch": ("Wordpress File Search",
        ("Stable tag: trunk", "* v1.2 - Support"), ("Stable tag: trunk", "* v1.3 - Fix")),
    "wp-block-pack": ("Block Collection for You – WP Block Pack",
        ("Stable tag: 1.1.6", "= 1.1.6 ="), ("Stable tag: 1.1.7", "= 1.1.7 =")),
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
        if VARIANT == "catchall":
            return self._send(200, "<html><body>You asked for %s</body></html>" % unquote(self.path))
        root = "/blog" if VARIANT == "subdir" else ""
        if not url.path.startswith(root + "/"):
            return self._send(404, "Not found")
        path = url.path[len(root):]
        if PRODUCT == "dsgvo":
            query = parse_qs(url.query)
            if path != "/" or "dsgvo_ytembeded" not in query or VARIANT == "other":
                return self._send(200, "<html><body>A WordPress site</body></html>")
            # WordPress adds slashes to $_REQUEST
            value = query["dsgvo_ytembeded"][0].replace('"', '\\"')
            if not VULN_MODE:
                value = html.escape(value)
            return self._send(200, '<div id="video_%s" />\n<a href="https://www.youtube.com/watch?v=%s">Youtube Video</a>\n'
                                   "</div>" % ("0123456789abcdef" * 2, value))
        if path != "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            return self._send(404, "Not found")
        title, affected, later = READMES[PRODUCT]
        stable, entry = affected if VULN_MODE else later
        if VARIANT == "other":
            title = "Some Other Plugin"
        return self._send(200, "=== %s ===\n%s\n\nMock.\n\n== Changelog ==\n\n%s\n* Release.\n"
                          % (title, stable, entry), "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
