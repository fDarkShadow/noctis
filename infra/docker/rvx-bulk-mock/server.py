#!/usr/bin/env python3
"""ReviewX (CVE-2025-10679): plugin readme and bulk review response route."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("RVX_MODE", "patched") == "vuln"
VARIANT = os.environ.get("RVX_VARIANT", "")

PRETTY = "/wp-json/reviewx/api/v1/reviews/bulk/ten/response"
PLAIN = "/?rest_route=/reviewx/api/v1/reviews/bulk/ten/response"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        version = "2.2.12" if VULN else "3.3.1"
        name = "Another Plugin" if VARIANT == "other" else "ReviewX - WooCommerce Product Reviews"
        return "=== %s ===\nContributors: reviewx\nStable tag: %s\n" % (name, version)

    def do_GET(self):
        prefix = "/blog" if VARIANT == "subdir" else ""
        if VARIANT == "catchall":
            self._send(200, "<html>Welcome</html>")
        elif self.path == prefix + "/wp-content/plugins/reviewx/README.txt":
            self._send(200, self._readme(), "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        prefix = "/blog" if VARIANT == "subdir" else ""
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if VARIANT == "catchall":
            self._send(200, "<html>Welcome</html>")
        elif self.path not in (prefix + PRETTY, prefix + PLAIN):
            self._send(404, "Not found")
        elif self.path == prefix + PRETTY and VARIANT == "plain":
            self._send(404, "Not found")
        elif VARIANT == "readme_only" or not VULN:
            self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that."}', "application/json")
        else:
            try:
                cls, method = json.loads(body)
            except (ValueError, TypeError):
                self._send(400, '{"code":"rest_invalid_json"}', "application/json")
                return
            error = "Call to undefined method %s::%s()" % (cls, method)
            if self.path == prefix + PLAIN and VARIANT != "plain":
                # With pretty permalinks WordPress keeps rest_route among the parameters.
                error = "Array callback must have exactly two elements"
            reply = {"status": "ERROR", "code": 0, "message": "Latest ten reviews fails",
                     "data": {"error": error}}
            self._send(200, json.dumps(reply), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
