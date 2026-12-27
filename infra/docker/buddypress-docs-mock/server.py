#!/usr/bin/env python3
"""WordPress with BuddyPress Docs: public Docs directory (CVE-2024-9207).

BPD_MODE: vuln (2.2.3 reflects parameter names raw in the sorting links), subdir (same under /wordpress),
private (2.2.3 whose directory needs a login), patched (2.2.4), other (no plugin, readme of another product),
echo (no BuddyPress Docs, but a theme that reflects the parameter names raw).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, quote, urlsplit

from mocklib import serve

MODE = os.environ.get("BPD_MODE") or os.environ.get("BPD_DEFAULT", "patched")
PREFIX = "/wordpress" if MODE == "subdir" else ""
ASSET = '<link rel="stylesheet" href="/wp-content/plugins/buddypress-docs/includes/css/screen.css?ver=6.6.2" />'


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
        if url.path == PREFIX + "/wp-content/plugins/buddypress-docs/readme.txt" and MODE not in ("other", "echo"):
            version = "2.2.4" if MODE == "patched" else "2.2.3"
            return self._send(200, "=== BuddyPress Docs ===\nStable tag: %s\n" % version, "text/plain")
        if url.path != PREFIX + "/docs/" or MODE == "private":
            return self._send(404, "Not found", "text/plain")
        pairs = parse_qsl(url.query, keep_blank_values=True)
        if MODE == "patched":
            query = "&#038;".join(quote(k) + "=" + quote(v) for k, v in pairs)
        else:
            query = "&#038;".join(k + "=" + html.escape(v) for k, v in pairs)
        asset = ASSET if MODE not in ("other", "echo") else ""
        self._send(200, '<html><head>%s</head><body><a href="%s/docs/?%s&#038;orderby=title">Title</a></body></html>'
                   % (asset, PREFIX, query))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
