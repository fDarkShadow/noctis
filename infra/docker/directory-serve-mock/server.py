#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# directory-serve. vuln = <= 1.3.7 with --delete (302 for any path), patched = 1.3.8 (403 outside
# the share), other = unrelated server that redirects every request to /.

MODE = os.environ.get("DSERVE_MODE", "patched")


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
        q = parse_qs(urlsplit(self.path).query)
        if MODE == "other":
            return self._send(302, "", headers={"Location": "/"})
        if q.get("delete") == ["true"] and q.get("file"):
            if MODE == "vuln":
                return self._send(302, "", headers={"Location": "/"})
            if ".." in unquote(q["file"][0]):
                return self._send(403, "Deletion must stay inside the shared directory.")
            return self._send(404, "File or directory not found.")
        self._send(200, "<html><head><title>Shared files</title><script>function beforeFileUpload(event){}</script>"
                        "</head><body>Directory Serve</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
