#!/usr/bin/env python3
"""WebErpMesv2 API mock (CVE-2026-22788), replies modelled on tags v1.18 and v1.19.

MOCK_VARIANT=other is another Laravel application with the same open paginated API.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WEM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            title = "Another app" if VARIANT == "other" else "WEB ERP MES"
            return self._send(200, "<html><head><title>%s</title><link href=\"/vendor/adminlte/dist/css/adminlte.min.css\">"
                                   "</head><body>Sign in</body></html>" % title)
        if path == "/api/company":
            if not VULN:
                return self._send(401, '{"message":"Unauthenticated."}', "application/json")
            url = "http:\\/\\/%s\\/api\\/company" % self.headers.get("Host", "erp")
            page = parse_qs(urlsplit(self.path).query).get("page", ["1"])[0]
            return self._send(200, '{"data":[],"links":{"first":"%s?page=1","next":null},"meta":{"current_page":%s,'
                                   '"last_page":1,"path":"%s","per_page":10,"total":0}}' % (url, int(page), url),
                              "application/json")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
