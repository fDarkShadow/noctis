#!/usr/bin/env python3
"""s3-proxy (CVE-2025-27088). vuln: 4.18.0, paths printed raw. patched: 4.18.1, markup stripped.
MOCK_VARIANT: mounted (only the listing under the /data/ mount reflects), other (another server echoing the path)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("S3PROXY_MODE", "patched") == "vuln"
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
        path = unquote(urlsplit(self.path).path)
        if not VULN:
            path = path.split("<")[0] + ("/" if path.endswith("/") else "")
        cache = [("Cache-Control", "no-cache, no-store, no-transform, must-revalidate, private, max-age=0"),
                 ("X-Accel-Expires", "0")]
        page = "<!DOCTYPE html>\n<html>\n  <body>\n    <h1>%s</h1>\n  </body>\n</html>\n"
        if VARIANT == "other":
            return self._send(404, "<html><body><h1>Not Found %s</h1></body></html>" % path)
        if VARIANT == "mounted":
            if path == "/":
                return self._send(200, "<!DOCTYPE html>\n<html>\n  <body>\n    <h1>Target buckets list</h1>\n"
                                  '<ul><li>d:<ul><li><a href="http://localhost/data/">x</a></li></ul></li></ul>',
                                  headers=cache)
            if not path.startswith("/data/"):
                return self._send(401, page % "Unauthorized", headers=cache)
            return self._send(200, page % ("Index of " + path), headers=cache)
        return self._send(404, page % ("Not Found " + path), headers=cache)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
