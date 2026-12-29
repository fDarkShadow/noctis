#!/usr/bin/env python3
"""OZ Canonical mock: readme.txt plus the canonical link of a 404 page (CVE-2025-22324).

vuln mode echoes the decoded PATH_INFO of /index.php/... into the link without escaping (quotes slashed, as
WordPress does); patched mode escapes it. OZC_LAYOUT: "plain" = plain permalinks (nothing echoed), "other" =
another plugin's readme under the same path. OZC_BASE: WordPress installed in a subdirectory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("OZC_MODE", "patched") == "vuln"
LAYOUT = os.environ.get("OZC_LAYOUT", "pretty")
BASE = os.environ.get("OZC_BASE", "")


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
        if path == BASE + "/wp-content/plugins/oz-canonical/readme.txt":
            name = "Some Other Plugin" if LAYOUT == "other" else "OZ Canonical"
            version = "0.5" if VULN else "0.6"
            self._send(200, f"=== {name} ===\nContributors: Andon\nStable tag: {version}\n\n== Description ==\n", "text/plain")
        elif path.startswith(BASE + "/index.php/"):
            info = unquote(path[len(BASE + "/index.php/"):]) if LAYOUT == "pretty" else ""
            if VULN:
                info = info.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
            else:
                info = html.escape(info)
            self._send(404, f'<html><head><link rel="canonical" href="http://localhost{BASE}/{info}" /></head><body>Not found</body></html>')
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
