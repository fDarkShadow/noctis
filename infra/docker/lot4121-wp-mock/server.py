#!/usr/bin/env python3
"""WordPress mock for two plugin flaws: Copymatic (CVE-2024-31351) and WP Photo Album Plus (CVE-2024-31377).

LOT4121_APP selects the plugin (copymatic | wppa). LOT4121_PREFIX is the WordPress folder. LOT4121_PROBE=off models an
install where the plugin script cannot be reached, leaving only the readme. Nothing is ever written.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT4121_MODE", "patched") == "vuln"
APP = os.environ.get("LOT4121_APP", "copymatic")
PREFIX = os.environ.get("LOT4121_PREFIX", "")
PROBE = os.environ.get("LOT4121_PROBE", "on") == "on"
# a second, fixed install at the web root (with LOT4121_PREFIX set)
FIXED_ROOT = os.environ.get("LOT4121_FIXED_ROOT", "off") == "on"
AJAX = "/wp-admin/admin-ajax.php"
ENDPOINT = "/wp-content/plugins/copymatic/endpoint.php"

README = {
    "copymatic": ("copymatic", "Copymatic - AI Content Writer & Generator", "1.6", "1.7"),
    "wppa": ("wp-photo-album-plus", "WP Photo Album Plus", "8.7.01.001", "8.7.01.002"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        slug, name, old, new = README[APP]
        if url.path == f"{PREFIX}/wp-content/plugins/{slug}/readme.txt":
            version = old if VULN else new
            return self._send(200, f"=== {name} ===\nContributors: noctis\nStable tag: {version}\n", "text/plain")
        if APP == "wppa" and FIXED_ROOT and url.path == AJAX:
            return self._send(200, "Security check failure 91")
        if APP == "wppa" and PROBE and url.path == PREFIX + AJAX:
            query = parse_qs(url.query)
            if query.get("action") == ["wppa"] and query.get("wppa-action") == ["import"]:
                if VULN:
                    return self._send(200, '{"code":"13","deleted":"0","continue":"0","reload":"0","done":0,"skip":0}')
                return self._send(200, "Security check failure 91")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if APP == "copymatic" and FIXED_ROOT and self.path == ENDPOINT:
            return self._send(200, '{"success":false,"reason":"Access denied"}')
        if APP == "copymatic" and PROBE and self.path == PREFIX + ENDPOINT:
            if not VULN:
                return self._send(200, '{"success":false,"reason":"Access denied"}')
            if body and b'"content"' not in body:
                return self._send(200, '{"success":false,"reason":"Empty content"}')
            return self._send(200, "")
        return self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
