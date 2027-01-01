#!/usr/bin/env python3
"""WordPress AJAX shortcode preview of three plugins (lot 6587).

WPSC_PLUGIN   uix-shortcodes | wp-asambleas | sp-blog-designer
WPSC_MODE     vuln: the anonymous preview renders [caption]; gated: it refuses anonymous visitors;
              echo: every request body is reflected back verbatim; absent: WordPress without the plugin
WPSC_VERSION  version announced by the plugin readme
WPSC_PREFIX   directory WordPress is installed in (default "")
WPSC_CLASSIC  "1": caption markup of a theme without HTML5 caption support (div and p)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

PLUGIN = os.environ.get("WPSC_PLUGIN", "uix-shortcodes")
MODE = os.environ.get("WPSC_MODE", "gated")
VERSION = os.environ.get("WPSC_VERSION", "1.0.0")
PREFIX = os.environ.get("WPSC_PREFIX", "")
CLASSIC = os.environ.get("WPSC_CLASSIC", "") == "1"
NONCE = "a1b2c3d4e5"

TITLE, README, ACTION, PARAM = {
    "uix-shortcodes": ("Uix Shortcodes", "readme.txt", "uixscform_ajax_shortcodepreview", "previewcode"),
    "wp-asambleas": ("WP-Asambleas", "README.txt", "process_shortcode_action", "shortcode"),
    "sp-blog-designer": ("SP Blog Designer", "readme.txt", "SPBD_preview_shortcode", "spbd_shortcode"),
}[PLUGIN]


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
        if MODE != "absent" and self.path == f"{PREFIX}/wp-content/plugins/{PLUGIN}/{README}":
            self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* change\n", "text/plain")
        elif self.path == f"{PREFIX}/":
            data = ""
            if PLUGIN == "wp-asambleas" and MODE in ("vuln", "echo"):
                data = f'<script>var wvp_local_data = {{"add_url":"x","nonce":"{NONCE}","ajaxurl":"x"}};</script>'
            self._send(200, f"<html><body>WordPress site{data}</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, raw)
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if self.path != f"{PREFIX}/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "absent" or form.get("action") != ACTION:
            return self._send(400, "0")
        if PLUGIN == "wp-asambleas" and form.get("security") != NONCE:
            return self._send(403, "-1")
        if MODE != "vuln":
            return self._send(200, "")
        code = form.get(PARAM, "")
        if PLUGIN == "wp-asambleas":
            code = f"[{code}]"
        m = re.fullmatch(r"\[caption width=1 caption=([A-Za-z0-9]+)\]x\[/caption\]", code)
        html = f'<figure style="width: 1px" class="wp-caption alignnone">x<figcaption class="wp-caption-text">{m.group(1)}</figcaption></figure>' if m else code
        if m and CLASSIC:
            html = f'<div style="width: 11px" class="wp-caption alignnone">x<p class="wp-caption-text">{m.group(1)}</p></div>'
        if PLUGIN == "wp-asambleas":
            return self._send(200, json.dumps({"result": "success", "html": html}).replace("/", "\\/"), "application/json")
        self._send(200, html)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
