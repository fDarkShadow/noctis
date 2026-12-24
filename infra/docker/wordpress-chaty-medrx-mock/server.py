#!/usr/bin/env python3
"""Chaty Pro / Fresh Framework / Ark Theme Core / Medical Prescription Attachment mock.

WP_MODE:     vuln | patched
LOT_PRODUCT: chaty | fresh | ark | medrx
LOT_VARIANT: assets  no readme.txt, the version only shows on the home page assets
             libs    no readme.txt, the home page only loads bundled libraries
             other   the readme.txt belongs to another product
             nophp   uploaded files are served as plain text (medrx)
The upload is emulated: nothing is executed or written to disk.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "chaty")
VARIANT = os.environ.get("LOT_VARIANT", "")
# slug, readme title, asset, vulnerable version, fixed version
PRODUCTS = {
    "chaty": ("chaty-pro", "Chaty Pro", "dist/js/script.js", "3.3.3", "3.3.4"),
    "fresh": ("fresh-framework", "Fresh Framework", "assets/js/script.js", "1.70.0", "1.70.1"),
    "ark": ("ark-core", "Ark Theme Core", "assets/js/frontend.js", "1.70.0", "1.71.0"),
    "medrx": ("medical-prescription-attachment-plugin-for-woocommerce",
              "Medical Prescription Attachment", "assets/js/frontend.js", "1.2.3", "1.3.0"),
}
SLUG, TITLE, ASSET, V_VULN, V_FIXED = PRODUCTS[PRODUCT]
VERSION = V_VULN if VULN else V_FIXED
BASE = "/wp-content/plugins/%s/" % SLUG
UPLOADS = "/wp-content/uploads/prescriptions/"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _home(self):
        suffix = "1700000000" if PRODUCT == "chaty" else ""
        if VARIANT == "libs":
            tags = '<script src="%sassets/js/swiper.min.js?ver=1.0.1"></script>' % BASE
        else:
            tags = ('<script src="%sassets/js/picmo-umd.min.js?ver=1.0.1"></script>'
                    '<script src="%s%s?ver=%s%s"></script>') % (BASE, BASE, ASSET, VERSION, suffix)
        return ('<html><head><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
                '%s</head><body>Shop</body></html>') % tags

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == BASE + "readme.txt" and VARIANT not in ("assets", "libs"):
            title = "Some Other Plugin" if VARIANT == "other" else TITLE
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, VERSION), "text/plain")
        if PRODUCT == "medrx" and path == "/cart/" and VARIANT != "other":
            return self._send(200, '<html><script>var wkwcpa = {"ajaxNonce":"0a1b2c3d4e"};</script>'
                                   '<script src="%sassets/js/frontend.js"></script></html>' % BASE)
        if path.startswith(UPLOADS) and path[len(UPLOADS):] in FILES:
            content = FILES[path[len(UPLOADS):]]
            m = re.search(r"<\?php echo (\d+)\*(\d+); unlink", content)
            if VARIANT == "nophp" or not m:
                return self._send(200, content, "text/plain")
            del FILES[path[len(UPLOADS):]]
            return self._send(200, str(int(m.group(1)) * int(m.group(2))))
        if path == "/" and VARIANT != "other":
            return self._send(200, self._home())
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if PRODUCT != "medrx" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if "wkwcpa_handle_prescription_session" not in body or "0a1b2c3d4e" not in body:
            return self._send(400, "0", "text/plain")
        m = re.search(r'filename="([^"/\\]+)"\r\nContent-Type: [^\r]+\r\n\r\n(.*?)\r\n--', body, re.S)
        if not m or not VULN:
            return self._send(200, '{"success":false}', "application/json")
        FILES[m.group(1)] = m.group(2)
        self._send(200, '{"success":true}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
