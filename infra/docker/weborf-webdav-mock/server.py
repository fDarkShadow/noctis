#!/usr/bin/env python3
# Mock of the Weborf WebDAV COPY handler (CVE-2026-142488).
# vuln: 1.7 behaviour without an auth provider. patched: 1.8 (403). blanket: 412 to every COPY.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WEBORF_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", reason=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return os.environ.get("WEBORF_SERVER", "weborf/1.5 (GNU/Linux)" if MODE == "vuln" else "weborf/1.8 (GNU/Linux)")

    def do_GET(self):
        self._send(404, "<h1>404 Page not found</h1>", "text/html")

    def do_COPY(self):
        if MODE == "blanket":
            return self._send(412, "Precondition Failed")
        if MODE != "vuln":
            return self._send(403, "Forbidden")
        dest = os.path.normpath("/srv/www" + self.headers.get("Destination", ""))
        if self.headers.get("Overwrite") == "T" and dest == "/etc/passwd":
            return self._send(412, "Precondition Failed")
        self._send(403, "Forbidden")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
