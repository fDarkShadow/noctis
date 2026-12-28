#!/usr/bin/env python3
"""WordPress with VR-Frases (CVE-2025-22636). vuln: 3.0.1, the quotes page echoes aut. patched: 4.1.0.
MOCK_VARIANT: noform (4.0.1 readme, no quotes page), v402 (4.0.2: same Stable tag, ships the loader), escaped (4.0.1,
quotes page escapes), other (another plugin's readme, no quotes page)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("VRF_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        form = VARIANT == "escaped" or (VULN and VARIANT == "")
        if url.path == "/wp-content/plugins/vr-frases/readme.txt":
            title = "Some Other Plugin" if VARIANT == "other" else "VR-Frases"
            tag = "4.0.1" if VARIANT in ("noform", "v402", "escaped", "other") else ("3.0.1" if VULN else "4.1.0")
            return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (title, tag), "text/plain")
        if url.path == "/wp-content/plugins/vr-frases/includes/vr-frases-loader.php" and VARIANT == "v402":
            return self._send(200, "")
        if form and "rest_route" in query:
            return self._send(200, '[{"link":"http:\\/\\/localhost\\/citas\\/"}]', "application/json")
        if form and url.path == "/citas/":
            author = query.get("aut", [""])[0]
            if VARIANT == "escaped":
                author = html.escape(author)
            return self._send(200, '<span class="search-item">%s</span><form id="frases-searchform"></form>' % author)
        if url.path == "/":
            return self._send(200, '<html><body><a href="/citas/">Citas</a></body></html>')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
