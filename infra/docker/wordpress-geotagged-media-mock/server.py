#!/usr/bin/env python3
"""Mock of the Geotagged Media marker map page: MOCK_MODE vuln (unescaped), patched (HTML-escaped), other (a site without the plugin that echoes)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path != "/" or query.get("notmpl", [""])[0] != "gtm_geomark":
            self._send(200, "<html><title>Lab</title></html>")
            return
        value = query.get("post_id", [""])[0]
        if MODE != "vuln":
            value = html.escape(value)
        if MODE == "other":
            self._send(200, f"<html><script>var post_id = {value};</script></html>")
            return
        self._send(200, f'<script type="text/javascript">\n    var post_id = {value};\n</script>\n<div id="gtm-marker-map" class="gtm-map">\n</div>\n')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
