#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: affected releases; patched: fixed releases; old: affected releases whose readme has no usable
# Stable tag; other: other products answering under the same folders.
MODE = os.environ.get("FLIPBOX_MAILER_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"
# slug: (readme file, title, fixed version, affected version)
READMES = {
    "terminal-africa": ("README.md", "Terminal Africa", "1.14.1", "1.14.0"),
    "related-videos-for-jw-player": ("readme.txt", "Related Videos for JW Player", "1.2.1", "1.2.0"),
    "scand-multi-mailer": ("readme.txt", "MultiMailer", "1.0.4", "1.0.3"),
    "wp-condition": ("readme.txt", "Health and Server Condition - Integrated with Google Page Speed", "5.0.0", "4.1.0"),
    "flip-boxes": ("readme.txt", "Cool Flipbox - Shortcode & Gutenberg Block", "1.9.0", "1.8.3"),
}
OLD = {
    "related-videos-for-jw-player": "=== Related Videos for JW Player ===\nVersion: 1.0\n\n== Changelog ==\n1.0 - First release.\n",
    "flip-boxes": "\ufeff=== Flipboxes - Ultimate Flipbox Styles ===\r\nStable tag:trunk\r\n\r\n== Changelog ==\r\n"
                  "<strong>Version 1.7.1 | 16 Oct 2020</strong>\r\n<strong>Version 1.7 | 15 Oct 2020</strong>\r\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path.startswith(PLUGINS):
            slug, _, name = path[len(PLUGINS):].partition("/")
            if slug in READMES and name == READMES[slug][0]:
                _, title, fixed, affected = READMES[slug]
                if MODE == "other":
                    return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n")
                if MODE == "old" and slug in OLD:
                    return self._send(200, OLD[slug])
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, fixed if FIXED else affected))
        if path == "/":
            return self._send(200, "<p>Welcome</p>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
