#!/usr/bin/env python3
"""WordPress mock for PixelYourSite (CVE-2024-7870), KB Support (CVE-2024-8632) and
Smart Online Order for Clover (CVE-2024-7032). MOCK_PRODUCT selects the plugin, MOCK_MODE is
vuln or patched, MOCK_VARIANT: "" | pro (paid PixelYourSite, version only) | catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "pys")
VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        request = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        path, _, query = self.path.partition("?")
        if VARIANT == "catchall":
            return self._send(200, '{"success":true,"data":{"replies":"","next_page":null}}',
                              extra={"Content-Disposition": 'attachment; filename="pys_debug.log"'})
        if PRODUCT == "pys" and VARIANT == "pro":
            ver = "10.4.2" if VULN else "10.4.3"
            if path == "/":
                return self._send(200, '<script src="/wp-content/plugins/pixelyoursite-pro/dist/scripts/public.js?ver=%s"></script>' % ver)
        elif PRODUCT == "pys" and path == "/":
            if VULN and query == "download_logs=meta":
                return self._send(200, "", "application/octet-stream",
                                  {"Content-Disposition": 'attachment; filename="pys_debug.log"'})
            return self._send(200, "<html>home</html>")
        if PRODUCT == "kbs" and path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            if "action=kbs_load_front_end_replies&" in request:
                if VULN:
                    return self._send(200, '{"success":true,"data":{"replies":"","next_page":null}}', "application/json")
                return self._send(200, "0")
            return self._send(400, "0")
        if PRODUCT == "clover" and path == "/wp-content/plugins/clover-online-orders/readme.txt":
            ver = "1.5.6" if VULN else "1.5.7"
            return self._send(200, "=== Smart Online Order for Clover ===\nStable tag: %s\n" % ver, "text/plain")
        self._send(404, "Not found")

    do_POST = do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
