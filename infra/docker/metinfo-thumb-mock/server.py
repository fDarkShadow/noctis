#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("METINFO_THUMB_MODE", "patched") == "vuln"
VARIANT = os.environ.get("METINFO_THUMB_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    SOURCE = "<?php\ndefine('M_NAME', 'include');\ndefine('M_CLASS', 'old_thumb');\n"

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/include/thumb.php":
            self._send(404, "Not found")
            return
        name = parse_qs(u.query).get("dir", [""])[0]
        if VARIANT == "everywhere":
            self._send(200, self.SOURCE, "image/jpeg")
        elif VARIANT == "other":
            self._send(200, self.SOURCE, "text/plain")
        elif VULN and name.startswith("http\\..\\") and name.endswith("\\thumb.php"):
            self._send(200, self.SOURCE, "image/jpeg")
        else:
            self._send(200, "", "image/jpeg")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
