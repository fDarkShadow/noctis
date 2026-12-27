#!/usr/bin/env python3
"""Whoogle Search mock: home page footer and the /element fetch endpoint."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln (0.8.3) | domainonly (1.2.4: only domain names are fetched) | patched (a later release that ignores
# the requested type) | other (not Whoogle) | noversion (patched build without a footer version)
MODE = os.environ.get("MOCK_MODE", "patched")
VERSION = {"vuln": "0.8.3", "domainonly": "1.2.4", "patched": "1.2.5"}.get(MODE, "")
GIF = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x01\x00\x00\x00\x00,"
OPENSEARCH = (b'<?xml version="1.0" encoding="utf-8"?>\n<OpenSearchDescription>\n'
              b"<ShortName>Whoogle</ShortName>\n</OpenSearchDescription>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            if url.path == "/":
                return self._send(200, "<html><head><title>Search</title></head><body></body></html>")
            return self._send(200, OPENSEARCH, query.get("type", ["text/xml"])[0])
        if url.path == "/":
            footer = f"Whoogle Search v{VERSION} ||" if VERSION else ""
            return self._send(200, "<html><head><title>Whoogle Search</title></head><body>"
                                   f'<p class="footer">{html.escape(footer)}</p></body></html>')
        if url.path == "/element":
            src = urlsplit(query.get("url", [""])[0])
            # Only the instance's own file is ever "fetched": localhost on 0.8.3. Later releases want a domain
            # name, which neither localhost nor the IP address the test targets is.
            if MODE == "vuln" and src.netloc == "localhost:5000" and src.path == "/opensearch.xml":
                return self._send(200, OPENSEARCH, query.get("type", ["text/xml"])[0])
            return self._send(200, GIF, "image/gif")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
