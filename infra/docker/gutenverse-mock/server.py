#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("GUTENVERSE_MODE", "patched") == "vuln"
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
        version = "4.2.6" if VULN else "4.2.7"
        path = self.path.split("?")[0]
        if VARIANT == "other":
            return self._send(200, "<html><title>Shop</title><p>Stable tag: 1.0.0</p></html>")
        if path == "/wp-content/plugins/gutenverse/readme.txt" and VARIANT not in ("asset", "libs"):
            return self._send(200, "=== Gutenverse - WordPress Blocks, Page Builder & Site Editor ===\n"
                              "Stable tag: %s\n\n== Changelog ==\n= %s =\n* Fixes\n" % (version, version),
                              "text/plain")
        if path == "/":
            asset = "lib/framework/assets/js/vendor/swiper.js?ver=3.2.4"
            if VARIANT != "libs":
                asset = "assets/css/frontend.css?ver=%s" % version
            return self._send(200, '<html><link href="/wp-content/plugins/gutenverse/%s" /></html>' % asset)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
