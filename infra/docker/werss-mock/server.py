#!/usr/bin/env python3
"""WeRSS mock. vuln: template= on /rss/ is evaluated; patched: 403 like the current image;
reflect: any other server that echoes the template back."""
import re
from urllib.parse import parse_qs, urlsplit
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WERSS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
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
        if not url.path.startswith("/rss/"):
            return self._send(404, '{"detail":"Not Found"}')
        template = query.get("template", [None])[0]
        if template is None:
            return self._send(200, '<?xml version="1.0"?><rss version="2.0"><channel><title>WeRss</title></channel></rss>', "text/plain")
        if MODE == "reflect":
            return self._send(200, template, "text/plain")
        if MODE != "vuln":
            return self._send(403, '{"detail":"This high-risk web feature is disabled"}')
        # Only integer products are computed.
        out = re.sub(r"\{\{=(\d+)\*(\d+)\}\}", lambda m: str(int(m.group(1)) * int(m.group(2))), template)
        self._send(200, out, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
