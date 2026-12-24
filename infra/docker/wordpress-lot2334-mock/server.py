#!/usr/bin/env python3
"""WordPress theme stylesheets, plugin readmes and the Immocaster include. MOCK_MODE: <mode>-<product>

mode: vuln | patched | other | noinclude (old readme, parameter ignored) | catchall (OPML for any name)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE, _, PRODUCT = os.environ.get("MOCK_MODE", "patched-immocaster").partition("-")

# file, name, vulnerable version, fixed (or next) version
PRODUCTS = {
    "immocaster": ("plugins/immocaster/readme.txt", "Immocaster Wordpress Plugin", "1.3.6", "1.3.7"),
    "scf": ("plugins/simple-contact-forms/README.txt", "Simple Contact Forms", "1.6.4", "1.6.5"),
    "saxon": ("themes/saxon/style.css", "Saxon", "1.9.3", "1.9.4"),
    "inhype": ("themes/inhype/style.css", "InHype", "1.5.2", "1.5.3"),
}

OPML = """<?xml version="1.0"?>
<opml version="1.0">
\t<head>
\t\t<title>Links for Mock</title>
\t\t<!-- generator="WordPress/6.2" -->
\t</head>
\t<body>
</body>
</opml>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, name, old, new = PRODUCTS[PRODUCT]
        url = urlsplit(self.path)
        ajax = parse_qs(url.query).get("immocaster_ajax")
        if PRODUCT == "immocaster" and url.path == "/" and ajax:
            if MODE == "catchall" or (MODE == "vuln" and ajax[0] == "../../../../wp-links-opml"):
                return self._send(200, OPML, "text/html")
            if MODE == "vuln":
                return self._send(500, "Fatal error: require_once(): Failed opening required file", "text/html")
            return self._send(200, "<html><title>Mock blog</title></html>", "text/html")
        if url.path != "/wp-content/" + path:
            return self._send(404, "Not found")
        if MODE == "other":
            # Same directory, another product.
            name = "Another Shop Kit"
        version = new if MODE == "patched" else old
        if path.endswith(".css"):
            self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, version), "text/css")
        else:
            self._send(200, "=== %s ===\nStable tag: %s\n\n== Description ==\nThe %s plugin.\n" % (name, version, name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
