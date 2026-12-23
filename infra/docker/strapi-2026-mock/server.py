#!/usr/bin/env python3
"""Strapi public collection /api/articles: 5.36.1 applies `where` (vuln), 5.37.0 drops it (patched).
STRAPI_VARIANT=private answers 403; =empty returns no entry for any query string."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN = os.environ.get("STRAPI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("STRAPI_VARIANT", "")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        hdr = [("X-Powered-By", "Strapi <strapi.io>")]
        if path != "/api/articles":
            return self._send(404, '{"data":null,"error":{"status":404,"name":"NotFoundError"}}', "application/json", hdr)
        if VARIANT == "private":
            return self._send(403, '{"data":null,"error":{"status":403,"name":"ForbiddenError"}}', "application/json", hdr)
        empty = VULN and unquote(query).startswith("where[updatedBy][id][$lt]=-1")
        if VARIANT == "empty" and query:
            empty = True
        n = 0 if empty else 3
        data = ",".join('{"id":%d,"title":"t"}' % i for i in range(1, n + 1))
        body = '{"data":[%s],"meta":{"pagination":{"page":1,"pageSize":25,"pageCount":%d,"total":%d}}}' % (data, 1 if n else 0, n)
        self._send(200, body, "application/json", hdr)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
