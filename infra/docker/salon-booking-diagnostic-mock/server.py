#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("SALON_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = "10.31.21" if VULN else "10.31.22"
        if VARIANT == "before-page":
            version = "10.30.17"
        base = "/wp-content/plugins/salon-booking-system/"
        path = self.path.split("?")[0]
        if VARIANT == "other":
            return self._send(200, "<html><title>Shop</title><p>Welcome</p></html>")
        if VULN and VARIANT not in ("no-diagnostic", "before-page") and path == base + "sln-server-diagnostic.php":
            return self._send(200, "<html><head><title>Salon Booking System - Server Diagnostic</title></head><body>"
                              "<h2>Server Information</h2><table><tr>\n<td><strong>PHP Version</strong></td>\n"
                              "                <td>8.2.12</td>\n</tr></table></body></html>")
        if path == base + "readme.txt":
            return self._send(200, "=== Salon Booking System - Free Version ===\nStable tag: %s\n" % version,
                              "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
