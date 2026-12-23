#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

from urllib.parse import urlsplit, parse_qs

VULN = os.environ.get("ALM_MODE", "patched") == "vuln"
# "other": no plugin; "sanitized": old plugin on a core that casts the value
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "other":
            self._send(404, "Not found")
        elif url.path == "/wp-admin/admin-ajax.php":
            q = parse_qs(url.query)
            if q.get("action") != ["alm_get_posts"] or q.get("query_type") != ["totalposts"]:
                self._send(400, "0")
                return
            count = 1
            args = q.get("custom_args", [""])[0]
            if VULN and VARIANT != "sanitized" and args.endswith("(6*7=43"):
                count = 0
            self._send(200, '{"totalposts":%d}' % count, "application/json")
        elif url.path == "/wp-content/plugins/ajax-load-more/README.txt":
            version = "8.0.0" if VULN else "8.0.1"
            self._send(200, "=== Ajax Load More - Infinite Scroll ===\nStable tag: %s\n" % version)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
