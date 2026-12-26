#!/usr/bin/env python3
"""Royal Elementor Addons upload handler (CVE-2024-1567) mock. Stores nothing.
ROYAL_MODE: vuln | patched | subpage (vulnerable, nonce only on a linked page) |
installdir (vulnerable, WordPress under /site, translated
messages) | fixed_tag (fixed handler, readme still announcing 1.3.94) | nononce (no nonce anywhere,
vulnerable readme) | nononce_fixed (no nonce, fixed readme) | other (unrelated site)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("ROYAL_MODE", "patched")
CONFIG = ('<script id="wpr-addons-js-js-extra">\nvar WprConfig = {"ajaxurl":"http:\\/\\/x\\/wp-admin\\/admin-ajax.php",'
          '"resturl":"http:\\/\\/x\\/wp-json\\/wpraddons\\/v1","nonce":"b90b69bad2","addedToCartText":"was added"};\n</script>')
PASSED = '{"success":true,"data":{"message":"File validation passed"}}'
REJECTED = '{"success":false,"data":{"cause":"filetype","message":"File type is not valid."}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if MODE == "installdir" and path == "/":
            return self._send(200, "<html><body>%s</body></html>" % CONFIG.replace("x\\/wp-admin", "x\\/site\\/wp-admin"))
        if path == "/":
            if MODE == "subpage":
                return self._send(200, '<html><body><a href="/contact/">contact</a></body></html>')
            if MODE.startswith("nononce"):
                return self._send(200, "<html><body>blog</body></html>")
            return self._send(200, "<html><body>%s</body></html>" % CONFIG)
        if path == "/contact/" and MODE == "subpage":
            return self._send(200, "<html><body>%s</body></html>" % CONFIG)
        if path == "/wp-content/plugins/royal-elementor-addons/readme.txt":
            version = "1.3.95" if MODE in ("patched", "nononce_fixed") else "1.3.94"
            return self._send(200, "=== Royal Elementor Addons and Templates ===\nStable tag: %s\n" % version,
                              "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1")
        if MODE == "other" or self.path != ("/site" if MODE == "installdir" else "") + "/wp-admin/admin-ajax.php" or "wpr_addons_upload_file" not in body:
            return self._send(404, "Not found")
        if "b90b69bad2" not in body or "validate" not in body or ".zip" not in body:
            return self._send(200, '{"success":false,"data":{"message":"Security check failed."}}',
                              "application/json")
        fixed = MODE in ("patched", "fixed_tag")
        passed = PASSED.replace("File validation passed", "Fichier valide") if MODE == "installdir" else PASSED
        self._send(200, REJECTED if fixed else passed, "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
