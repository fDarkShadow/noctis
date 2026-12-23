#!/usr/bin/env python3
"""WPAdverts classifieds-types endpoint (CVE-2026-11801). Modes: vuln, vuln_subdir (/wordpress), patched, catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPADVERTS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, '{"status":"200","data":[]}', "application/json")
        prefix = "/wordpress" if MODE == "vuln_subdir" else ""
        if self.path in (prefix + "/?rest_route=/wpadverts/v1/classifieds-types",
                         prefix + "/wp-json/wpadverts/v1/classifieds-types"):
            if MODE.startswith("vuln"):
                return self._send(200, '{"status":"200","data":[{"post_type":"advert","label":"Classifieds",'
                                  '"taxonomies":[],"form_schemes_default":{"publish":[]},"contact":[]}]}',
                                  "application/json")
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.",'
                              '"data":{"status":401}}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
