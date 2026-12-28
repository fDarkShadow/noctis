#!/usr/bin/env python3
"""Mock of the readme.txt of five WordPress plugins. LOT6115_MODE: vuln (last affected release), patched
(first release past the range) or other (an unrelated plugin under the same slugs)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LOT6115_MODE", "patched")
PLUGINS = {
    "better-wlm-api": ("Better WishList API", "vendor", "1.1.3", "1.1.4"),
    "eazy-under-construction": ("Eazy Under Construction", "vendor", "1.0", "2.0"),
    "xml-for-avito": ("XML for Avito (+API)", "vendor", "2.5.2", "2.5.3"),
    "wishlist": ("Wishlist ", "pickplugins", "1.0.39", "1.0.40"),
    "realtyna-provisioning": ("Realtyna Provisioning", "vendor", "1.2.2", "1.2.3"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = self.path.split("?")[0].strip("/").split("/")
        if len(parts) == 4 and parts[:2] == ["wp-content", "plugins"] and parts[3] == "readme.txt" and parts[2] in PLUGINS:
            name, author, old, new = PLUGINS[parts[2]]
            if MODE == "other":
                name, author = "Another Plugin", "someone"
            return self._send(200, "=== %s ===\nContributors: %s\nStable tag: %s\n" % (name, author, old if MODE != "patched" else new))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
