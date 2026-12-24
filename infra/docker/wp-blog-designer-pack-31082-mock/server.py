#!/usr/bin/env python3
"""News & Blog Designer Pack mock for CVE-2025-31082, shaped on the replies of releases 4.0 and 4.0.1.
Modes (BDP_MODE): vuln (4.0), patched (4.0.1), noreadme (4.0, readme hidden), noposts (4.0, no published post),
catchall (every POST answers with the OPML document), other (not the plugin)."""
import json
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BDP_MODE", "patched")
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links for mock</title>\n\t</head>\n\t<body>\n</body>\n</opml>\n'
CARD = '<div class="bdpp-post-grid bdpp-post-1"><h2 class="bdpp-post-title">Hello world!</h2></div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply(self, data, count):
        body = {"status": 1, "msg": "Success", "shortcode": "bdp_masonry", "count": count, "data": data, "last_page": 1}
        self._send(200, json.dumps(body, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def do_GET(self):
        if MODE in ("vuln", "patched", "noposts") and self.path == "/wp-content/plugins/blog-designer-pack/readme.txt":
            version = "4.0.1" if MODE == "patched" else "4.0"
            return self._send(200, "=== Blog Grid & Post Grid By News & Blog Designer Pack ===\nStable tag: %s\n" % version,
                              "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if MODE == "catchall":
            return self._reply(OPML, 1)
        if MODE == "other" or self.path != "/wp-admin/admin-ajax.php" or form.get("action") != ["bdp_load_more_posts"]:
            return self._send(400, "0")
        if MODE == "noposts":
            return self._reply("", 0)
        if MODE == "patched":
            return self._reply(CARD, 1)
        design = json.loads(form.get("shrt_param", ["{}"])[0]).get("design", "")
        target = posixpath.normpath("wp-content/plugins/blog-designer-pack/templates/masonry/%s.php" % design)
        if target == "wp-links-opml.php":
            return self._reply(OPML, 1)
        if target == "wp-content/plugins/blog-designer-pack/templates/masonry/design-1.php":
            return self._reply(CARD, 1)
        self._reply("", 1)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
