#!/usr/bin/env python3
"""IIS INDEX_ALLOCATION authentication bypass mock. IIS_MODE: vuln (the protected folder served without credentials
when its name is followed by ::$INDEX_ALLOCATION or :$i30:$INDEX_ALLOCATION) | patched (the suffix gives 404) |
blanket (any path holding INDEX_ALLOCATION answers 200 -> the random-folder control suppresses it).
IIS_OTHER=1: the server is not IIS (Server: Apache). Protected folder: /admin (401 for every file without credentials)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("IIS_MODE", "patched")
SERVER = "Apache/2.4.58" if os.environ.get("IIS_OTHER", "") == "1" else "Microsoft-IIS/7.5"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        has_ia = "INDEX_ALLOCATION" in path
        if MODE == "blanket" and has_ia:
            return self._send(200, "<html>ok</html>")
        if path.startswith("/admin/") and not has_ia:
            return self._send(401, "<html>Unauthorized</html>", {"WWW-Authenticate": 'Basic realm="admin"'})
        if MODE == "vuln" and has_ia and path.startswith("/admin"):
            return self._send(200, "<html>admin panel</html>")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
