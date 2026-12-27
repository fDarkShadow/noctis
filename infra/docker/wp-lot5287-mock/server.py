#!/usr/bin/env python3
"""PDF Thumbnail Generator, Seriously Simple Stats, GetResponse Forms by Optin Cat and
Beam me up Scotty readmes. LOT5287_MODE: vuln, patched, other (another product's readmes),
catchall (same answer to everything), trunk (old GetResponse, Stable tag: trunk),
oldname (Beam me up Scotty 1.0 readme title)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("LOT5287_MODE", "patched")
# slug: (readme title, vulnerable version, fixed version)
PLUGINS = {
    "pdf-thumbnail-generator": ("PDF Thumbnail Generator", "1.3", "1.4"),
    "seriously-simple-stats": ("Seriously Simple Stats", "1.6.0", "1.7.0"),
    "getresponse": ("GetResponse Forms by Optin Cat", "2.5.7", "2.5.8"),
    "beam-me-up-scotty": ("Beam me up Scotty - Back to Top Button", "1.0.21", "1.0.22"),
}
CATCHALL = "".join("=== %s ===\r\nStable tag: trunk\r\n" % p[0] for p in PLUGINS.values())


def readme(path):
    for slug, (name, vuln, fixed) in PLUGINS.items():
        if path != "/wp-content/plugins/%s/readme.txt" % slug:
            continue
        version = fixed if MODE == "patched" else vuln
        if MODE == "other":
            name = "Another Plugin"
        if MODE == "trunk" and slug == "getresponse":
            return ("=== %s ===\r\nStable tag: trunk\r\n\r\n== Changelog ==\r\n"
                    "= %s 2.0.4 =\r\n* x\r\n\r\n= %s 2.0.2 =\r\n" % (name, name, name))
        if MODE == "oldname" and slug == "beam-me-up-scotty":
            name, version = "Beam me up Scotty", "1.0"
        return "=== %s ===\r\nStable tag: %s\r\n" % (name, version)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, CATCHALL, "text/plain")
        body = readme(urlsplit(self.path).path)
        if body is not None:
            return self._send(200, body, "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
