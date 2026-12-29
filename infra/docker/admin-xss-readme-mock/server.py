#!/usr/bin/env python3
"""WordPress readme mock for Ultimate Subscribe, Custom List Table Example, Len Slider, Post Meta and
Secret Meta (MOCK_PRODUCT). MOCK_VARIANT=other serves another product, =oldname (Secret Meta) the title of
the older releases, =uppercase (Post Meta) only README.txt, as release 1.1.0 ships it.
MOCK_PREFIX moves WordPress into a sub-directory."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "subscribe")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug, readme title, last affected version, later version
PLUGINS = {
    "subscribe": ("ultimate-subscribe", "Ultimate Subscribe", "1.3", "1.4"),
    "listtable": ("custom-list-table-example", "Custom List Table Example", "1.4.1", "1.5"),
    "lenslider": ("len-slider", "Len Slider", "2.0.11", "2.0.12"),
    "postmeta": ("post-meta", "Post Meta", "1.0.9", "1.1.0"),
    "secretmeta": ("facebook-secret-meta", "Secret Meta", "1.2.1", "1.2.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, title, old, new = PLUGINS[PRODUCT]
        name = "README.txt" if VARIANT == "uppercase" else "readme.txt"
        if urlsplit(self.path).path != "%s/wp-content/plugins/%s/%s" % (PREFIX, slug, name):
            return self._send(404, "Not found")
        version = old if VULN else new
        if VARIANT == "other":
            title = "Another Plugin"
        elif VARIANT == "oldname":
            title = "Facebook " + title
        history = "".join("= %s =\r\n* Release.\r\n\r\n" % v for v in ("1.0", version))
        return self._send(200, "=== %s ===\r\nStable tag: %s\r\n\r\n== Changelog ==\r\n\r\n%s"
                          % (title, version, history))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
