#!/usr/bin/env python3
"""MDTF mock (CVE-2024-34434): plugin readme and the search reset AJAX action.

MOCK_MODE: vuln (renders the injected audio shortcode), patched (1.3.3.3), blocked (affected readme,
AJAX refused), backport (affected readme, fixed code), other (another plugin), echo (answers every
request with what it was sent).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
README = PREFIX + "/wp-content/plugins/wp-meta-data-filter-and-taxonomy-filter/readme.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == README:
            name = "Another Plugin" if MODE == "other" else "MDTF - Meta Data and Taxonomies Filter"
            version = "1.3.3.3" if MODE == "patched" else "1.3.3.2"
            self._send(200, f"=== {name} ===\nStable tag: {version}\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            self._send(200, body)
            return
        args = {k: v[0] for k, v in parse_qs(body).items()}
        if (
            self.path != PREFIX + "/wp-admin/admin-ajax.php"
            or args.get("action") != "mdf_encode_search_get_params"
            or args.get("mode") != "reset"
            or args.get("is_ajaxed_reset") != "1"
            or args.get("type") != "shortcode"
        ):
            self._send(400, "0")
            return
        if MODE == "blocked":
            self._send(403, "Forbidden")
            return
        hit = re.search(r"\]\[audio src=([a-z0-9]+\.mp3)\]", args.get("shortcode_id", ""))
        if MODE == "vuln" and hit:
            src = f"http://{hit[1]}?_=1"
            self._send(
                200,
                '<audio class="wp-audio-shortcode" id="audio-0-1" preload="none" controls="controls">'
                f'<source type="audio/mpeg" src="{src}" /></audio>"]',
            )
        else:
            self._send(200, "This shortcode does not exists!")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
