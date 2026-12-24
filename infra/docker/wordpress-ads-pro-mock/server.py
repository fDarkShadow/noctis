#!/usr/bin/env python3
"""WordPress with the Ads Pro plugin.

ADS_PRO_MODE: vuln (preview includes ../ paths), patched (refuses them), catchall (answers every
request with the example ad text), other (WordPress without the plugin).
ADS_PRO_README: when set, readme.txt is served with that Stable tag.
ADS_PRO_PREFIX: sub-directory the site is installed in.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ADS_PRO_MODE", "patched")
README = os.environ.get("ADS_PRO_README", "")
PREFIX = os.environ.get("ADS_PRO_PREFIX", "")
EXAMPLE = "<div class=\"bsaProItem\">Example PHP Ad</div>"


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
        if MODE == "catchall":
            self._send(200, EXAMPLE)
        elif README and path == PREFIX + "/wp-content/plugins/ap-plugin-scripteo/readme.txt":
            self._send(200, "=== Ads Pro Plugin ===\nStable tag: %s\n" % README, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE == "catchall":
            self._send(200, EXAMPLE)
        elif urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "other" or form.get("action") != ["bsa_preview_callback"]:
            self._send(400, "0")
        elif MODE == "vuln" and form.get("bsa_template") == ["../php/example"]:
            self._send(200, EXAMPLE)
        else:
            self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
