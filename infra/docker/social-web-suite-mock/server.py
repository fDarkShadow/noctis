#!/usr/bin/env python3
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("SWS_MODE", "patched") == "vuln"
PREFIX = os.environ.get("MOCK_PREFIX", "")
VARIANT = os.environ.get("MOCK_VARIANT", "")
EMPTY_SECRET_HASH = "7104dd9666365558d9a4afbf4653d5afacef36ee099d8c7a043db29225ba8d90"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).replace("/", "\\/").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if VARIANT == "catchall":
            # Echoes the request: must stay clean.
            self._send(200, {"excluded_data": [], "echo": self.path})
            return
        if (url.path != PREFIX + "/wp-admin/admin-ajax.php" or VARIANT == "other"
                or query.get("action") != "sws_list_posts"):
            self._send(400, 0)
            return
        # patched: the secret is set, so the empty-secret signature is refused.
        if not VULN_MODE or query.get("hash") != EMPTY_SECRET_HASH:
            self._send(200, {"status": "Error", "msg": "Invalid Call"})
            return
        m = re.search(r"UNION SELECT (\d+)\*(\d+),", query.get("exclude_posts", ""))
        rows = []
        if m:
            rows = [{"ID": str(int(m.group(1)) * int(m.group(2))), "post_title": "2", "post_type": "3"}]
        self._send(200, {"status": "OK", "data": [], "posts": [], "excluded_data": rows, "total": 0})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
