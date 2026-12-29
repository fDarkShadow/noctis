#!/usr/bin/env python3
"""Post Grid Master (ajax-filter-posts) mock — CVE-2024-11642.

PGM_MODE: vuln (3.4.12: grid_style reaches the template path, read_more_text printed raw, CVE-2025-5084) | patched (3.4.13: sanitize_file_name) |
vuln_nononce (3.4.12, front page without the grid script) | reflect (returns OPML for every grid_style) |
xss_fixed (3.4.14: read_more_text escaped).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PGM_MODE", "patched")
VERSION = {"patched": "3.4.13", "reflect": "3.4.13", "xss_fixed": "3.4.14"}.get(MODE, "3.4.12")
NONCE = "be62fd5147"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links for Lab</title></head><body></body></opml>'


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
        path = urlsplit(self.path).path
        if path == "/":
            script = "" if MODE == "vuln_nononce" else (
                '<script>var asr_ajax_params = {"nonce":"%s","asr_ajax_url":"/wp-admin/admin-ajax.php"};</script>' % NONCE)
            return self._send(200, "<html><head>%s</head><body>Hello world!</body></html>" % script)
        if path == "/wp-content/plugins/ajax-filter-posts/readme.txt":
            return self._send(200, "=== Post Grid Master ===\nStable tag: %s\n" % VERSION, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = parse_qs(data)
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != ["asr_filter_posts"]:
            return self._send(400, "0")
        if form.get("nonce") != [NONCE]:
            return self._send(200, "Permission Denied. Please disable nonce check from settings.")
        style = form.get("argsArray[grid_style]", ["default"])[0]
        if MODE not in ("patched", "xss_fixed") and style == "../../../../../wp-links-opml" or MODE == "reflect":
            inner = OPML
        else:
            inner = ""
        text = form.get("argsArray[read_more_text]", [""])[0]
        if text and MODE != "reflect":
            if MODE == "xss_fixed":
                text = html.escape(text)
            inner += '<div class="gm_read_more"><a href="/?p=1" class="am__readmore am__read_more_link">%s</a></div>' % text
        self._send(200, '<div class="am_post_grid am__col-3 am_layout_1">%s</div>' % inner)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
