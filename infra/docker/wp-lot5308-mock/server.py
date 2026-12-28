#!/usr/bin/env python3
"""BuddyForms, User Rights Access Manager and Relevanssi readmes. LOT5308_MODE: vuln, patched,
other (another product's readmes), stale-tag (Relevanssi 4.23.0), catchall (same answer to everything)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("LOT5308_MODE", "patched")
# slug: (readme title, vulnerable version, fixed version). User Rights Access Manager has no fixed
# release: its "fixed" value is a hypothetical later one.
PLUGINS = {
    "buddyforms": ("Post Form - Registration Form - Profile Form for User Profiles", "2.8.5", "2.8.6"),
    "user-rights-access-manager": ("User Rights Access Manager", "1.1.3", "1.1.4"),
    "relevanssi": ("Relevanssi - A Better Search", "4.22.1", "4.22.2"),
}
CATCHALL = "".join("=== %s ===\r\nStable tag: trunk\r\n" % p[0] for p in PLUGINS.values())


# readme of the Relevanssi 4.23.0 package: the Stable tag is mistyped
STALE_TAG = ("=== Relevanssi - A Better Search ===\r\nStable tag: 4.2.30\r\n\r\n"
             "== Changelog ==\r\n= 4.23.0 =\r\n* Fixes.\r\n")


def readme(path):
    for slug, (name, vuln, fixed) in PLUGINS.items():
        if path != "/wp-content/plugins/%s/readme.txt" % slug:
            continue
        if MODE == "other":
            name = "Another Plugin"
        if MODE == "stale-tag" and slug == "relevanssi":
            return STALE_TAG
        return "=== %s ===\r\nStable tag: %s\r\n" % (name, fixed if MODE == "patched" else vuln)
    return None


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
        if MODE == "catchall":
            return self._send(200, CATCHALL)
        body = readme(urlsplit(self.path).path)
        if body is not None:
            return self._send(200, body)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
