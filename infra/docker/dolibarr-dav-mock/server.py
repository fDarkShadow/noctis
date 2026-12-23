#!/usr/bin/env python3
# Mock of htdocs/dav/fileserver.php with DAV_ALLOW_PUBLIC_DIR (CVE-2026-142691).
# vuln: anonymous COPY is processed by Sabre. patched: dot segments refused.
# auth: public directory disabled (401). other: plain web server.
# DOLIBARR_PREFIX moves the application under a sub-directory.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("DOLIBARR_MODE", "patched")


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

    def do_COPY(self):
        prefix = os.environ.get("DOLIBARR_PREFIX", "")
        base = prefix + "/dav/fileserver.php/public/"
        if MODE == "other" or not self.path.startswith(base):
            return self._send(404, "<h1>Not Found</h1>", "text/html")
        if MODE == "auth":
            return self._send(401, "No 'Authorization: Basic' header found.")
        dest = unquote(self.headers.get("Destination", ""))
        if MODE != "vuln" and "/../" in dest:
            return self._send(403, "", reason="DAV request not allowed")
        name = self.path[len(base):]
        self._send(404, '<?xml version="1.0" encoding="utf-8"?>\n<d:error xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns">\n'
                   "  <s:exception>Sabre\\DAV\\Exception\\NotFound</s:exception>\n"
                   "  <s:message>File with name /var/www/documents/dav/public/" + name + " could not be located</s:message>\n</d:error>\n",
                   "application/xml; charset=utf-8")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
