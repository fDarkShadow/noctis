#!/usr/bin/env python3
"""WP Review Slider Pro load-more SQL injection (CVE-2026-8441). RS_MODE: vuln | patched | slow (every reply is slow)."""
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True).items()}

MODE = os.environ.get("RS_MODE", "patched")
VERSION = os.environ.get("RS_VERSION", "12.7.3")
NONCE = "209c867093"
BLOCK = os.environ.get("RS_PAGE", "full")  # full | noform (assets only) | libs (library assets only)
ASSETS = ('<link href="http://example.test/wp-content/plugins/wp-review-slider-pro/public/css/wprevpro_w3_min.css?ver=%s_2">'
          '<script src="http://example.test/wp-content/plugins/wp-review-slider-pro/public/js/wprev-public.min.js?ver=%s_2"></script>') % (VERSION, VERSION)
LIBS = '<script src="/wp-content/plugins/wp-review-slider-pro/public/js/vendor/slick.min.js?ver=1.8.1"></script>'
FORM = ('<script>var wprevpublicjs_script_vars = {"wpfb_nonce":"%s","page_id":"12"};</script>'
        '<button class="wprevpro_load_more_btn" data-tid="1" data-notinstring="1,2"></button>') % NONCE


class Handler(Base):
    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found")
        body = LIBS if BLOCK == "libs" else ASSETS + (FORM if BLOCK == "full" else "")
        self._send(200, "<html><head>%s</head><body>reviews</body></html>" % body)

    def do_POST(self):
        f = self._form()
        if self.path != "/wp-admin/admin-ajax.php" or f.get("action") != "wprp_load_more_revs":
            return self._send(400, "0")
        if f.get("wpfb_nonce") != NONCE:
            return self._send(403, "-1")
        value = f.get("notinstring", "")
        if MODE == "slow":
            time.sleep(5)
        elif MODE == "vuln" and "SLEEP(5)" in value:
            time.sleep(5)
        self._send(200, "<div class='wprevpro_review'></div>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
