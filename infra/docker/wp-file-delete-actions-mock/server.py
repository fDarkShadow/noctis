#!/usr/bin/env python3
# WordPress mock for the two file deletion actions (CVE-2025-6065, CVE-2025-7643). PRODUCT: resizer | attachment.
# MODE: vuln | patched | referer_redirect (redirects any request back to its Referer) | other.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WPDEL_MODE", "patched")
PRODUCT = os.environ.get("WPDEL_PRODUCT", "resizer")
PLUGIN = "/wp-content/plugins/image-resizer-on-the-fly"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        referer = self.headers.get("Referer", "")
        if MODE == "other":
            return self._send(200, "<html><title>Some site</title></html>")
        if url.path.endswith("/readme.txt"):
            if PRODUCT == "resizer" and url.path == PLUGIN + "/readme.txt":
                return self._send(200, "=== Image Resizer On The Fly ===\nStable tag: 1.1\n")
            return self._send(404, "Not found")
        if MODE == "referer_redirect":
            return self._send(302, headers={"Location": referer or "/"})
        if PRODUCT == "resizer" and url.path == PLUGIN + "/image-resizer-on-the-fly.php":
            if MODE == "vuln" and q.get("task") == "delete":
                return self._send(302, headers={"Location": referer})
            return self._send(200 if MODE == "vuln" else 403)
        if PRODUCT == "attachment" and url.path == "/" and q.get("page") == "attachment_manager":
            if MODE == "vuln" and q.get("action") == "remove":
                return self._send(302, headers={"Location": "options-general.php?page=attachment_manager&remove=false"})
        self._send(200, "<html><title>WordPress</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
