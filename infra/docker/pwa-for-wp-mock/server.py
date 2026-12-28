#!/usr/bin/env python3
"""PWA for WP & AMP mock. PWA_MODE: vuln | patched | nopush | other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve
from urllib.parse import parse_qs, urlsplit

MODE = os.environ.get("PWA_MODE", "patched")
NONCE = "1b16174e45"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/pwa-for-wp/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another PWA ===\nStable tag: 1.7.72\n", "text/plain")
            v = "1.7.73" if MODE == "patched" else "1.7.72"
            return self._send(200, "=== PWA for WP & AMP ===\nStable tag: %s\n" % v, "text/plain")
        if path == "/" and MODE != "other":
            push = "" if MODE == "nopush" else (
                '<script>var pwaforwp_obj = {"ajax_url":"/wp-admin/admin-ajax.php","pwa_ms_prefix":"",'
                '"pwa_home_url":"/","pwaforwp_security_nonce":"%s"};</script>' % NONCE)
            return self._send(200, '<html><head><link href="/wp-content/plugins/pwa-for-wp/assets/css/pwaforwp-main.min.css">'
                              '</head><body>%s</body></html>' % push)
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = parse_qs(data, keep_blank_values=True)
        if urlsplit(self.path).path == "/wp-admin/admin-ajax.php" and form.get("action") == ["pwaforwp_store_token"]:
            if MODE == "vuln" and form.get("pwaforwp_security_nonce") == [NONCE] and form.get("token") == [""]:
                return self._send(200, '{"status":"f","mesg":"Token Not Saved"}')
            return self._send(200, "0")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
