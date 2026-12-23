#!/usr/bin/env python3
"""InvoicePlane guest/get/get_file: vuln (1.6.3), patched (1.6.4, 404), win (Windows host), echo (no file content), catchall (not
InvoicePlane: a passwd file as an attachment to every request)."""
import os
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("INVOICEPLANE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if MODE != "catchall":
            self.send_header("Set-Cookie", "ip_csrf_cookie=noctismock; path=/; SameSite=Strict")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "application/octet-stream",
                              [("Content-Disposition", 'attachment; filename="passwd"')])
        prefix = os.environ.get("INVOICEPLANE_BASE", "") + "/index.php?/guest/get/get_file/"
        if not self.path.startswith(prefix):
            return self._send(404, "Not found")
        name = unquote(self.path[len(prefix):])
        attach = [("Content-Disposition", 'attachment; filename="%s"' % name)]
        if MODE == "vuln" and name.startswith("../") and name.endswith("etc/passwd"):
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "application/octet-stream", attach)
        if MODE == "win" and name.startswith("../") and name.endswith("windows/win.ini"):
            return self._send(200, "; for 16-bit app support\r\n[fonts]\r\n", "application/octet-stream", attach)
        if MODE == "echo":
            return self._send(200, "File not found: " + self.path)
        self._send(404, "File not found or access denied", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
