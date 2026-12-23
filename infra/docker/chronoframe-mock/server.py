#!/usr/bin/env python3
"""ChronoFrame mock: public settings and the setup wizard field list."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("CHRONOFRAME_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
JSON = "application/json"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "other":
            return self._send(200, "<html>Welcome</html>")
        if self.command == "GET" and self.path == "/api/system/settings/all":
            first = "true" if VARIANT == "fresh" else "false"
            return self._send(200, '{"data":{"system":{"firstLaunch":%s},"app":{"title":"ChronoFrame"}}}' % first, JSON)
        if self.command == "GET" and self.path == "/api/wizard/schema?namespace=site":
            if VULN:
                return self._send(200, '{"namespace":"site","fields":[]}', JSON)
            return self._send(403, '{"statusCode":403,"message":"Setup already completed"}', JSON)
        self._send(404, "Not found")

    do_GET = do_POST = do_PUT = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
