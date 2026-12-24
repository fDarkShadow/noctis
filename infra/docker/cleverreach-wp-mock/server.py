#!/usr/bin/env python3
"""WordPress + CleverReach WP article search mock for CVE-2025-7036.
CR_MODE: vuln | patched (title is a bound value) | echo (reflects the request body) | other."""
import os
import re
import json
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CR_MODE", "patched")
FILTERS = [{"name": "Article ID", "query_key": "id"}, {"name": "Article Title", "query_key": "title"}]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        form = {k: v[0] for k, v in parse_qs(data).items()}
        if MODE == "other" or "cleverreach_wp_controller=Article_Search" not in urlsplit(self.path).query:
            return self._send(200, "<html><title>Some site</title></html>", "text/html")
        if form.get("get") == "filter":
            return self._send(200, json.dumps(FILTERS, separators=(",", ":")))
        items = []
        title = form.get("title", "")
        if MODE == "echo":
            items = [{"title": title}]
        m = re.search(r"UNION SELECT .*CONCAT\('(\w+)','(\w+)'\)", title)
        if MODE == "vuln" and m:
            items = [{"title": m.group(1) + m.group(2)}]
        self._send(200, json.dumps({"settings": {"type": "content"}, "items": items}, separators=(",", ":")))

    def do_GET(self):
        self._send(200, "<html><title>Some site</title></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
