#!/usr/bin/env python3
"""WordPress mock for the lot 6448 tests (CVE-2025-12043 / 12074 / 12093 / 12098). Nothing is stored or created.

LOT6448_PRODUCT: autochat | context | voidek | academy. LOT6448_MODE: vuln | patched.
LOT6448_VARIANT: other (a WordPress without the product), catchall (every path answers the same page),
assets (Academy Pro without readme), libs (only bundled libraries carry version numbers).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT6448_PRODUCT", "")
VULN = os.environ.get("LOT6448_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6448_VARIANT", "")
CATCHALL = '{"data":[],"modalHeader":"x","modalBody":null,"modalFooter":"x","note":""}\nAutochat\nStable tag: 1.0.0\n'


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

    def _ajax(self, params):
        action = params.get("action", [""])[0]
        if VARIANT != "other":
            if PRODUCT == "voidek" and action == "voidempo_get_holidays" and VULN:
                return self._send(200, '{"data":[]}', "application/json")
            if PRODUCT == "context" and action == "context_blog_modal_popup":
                if VULN:
                    return self._send(200, '{"modalHeader":"<a class=\\"btn btn-primary\\" href=\\"\\">Full view<\\/a>",'
                                           '"modalBody":null,"modalFooter":"<button>Close<\\/button>"}',
                                      "application/json")
                return self._send(200, '{"success":false,"data":{"message":"Post not found."}}', "application/json")
        return self._send(400, "0")

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "catchall":
            return self._send(200, CATCHALL)
        if VARIANT == "other":
            return self._send(404, "Not found")
        if PRODUCT == "autochat" and path == "/wp-content/plugins/auyautochat-for-wp/readme.txt":
            # 1.1.9 is the last release: the clean host announces an invented later one.
            ver = "1.1.9" if VULN else "1.2.0"
            return self._send(200, "=== Plugin Name ===\nContributors: autochat\nStable tag: %s\n\n"
                                   "Autochat - Automatic chat conversation 24x7!\n" % ver, "text/plain")
        if PRODUCT == "academy":
            ver = "3.3.8" if VULN else "3.3.9"
            if path == "/wp-content/plugins/academy-pro/readme.txt" and VARIANT not in ("assets", "libs"):
                return self._send(200, "=== Academy LMS Pro ===\nStable tag: %s\n" % ver, "text/plain")
            if path == "/":
                own = "" if VARIANT == "libs" else (
                    '<script src="/wp-content/plugins/academy-pro/assets/build/frontendCommon.%s.js?ver=1700000000">'
                    '</script>' % ver)
                return self._send(200, '<html><head><link rel="stylesheet" href="/wp-content/plugins/academy-pro/'
                                       'assets/lib/plyr.3.0.1.css?ver=3.0.1">%s</head><body>Courses</body></html>' % own)
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("utf-8", "replace")
        if VARIANT == "catchall":
            return self._send(200, CATCHALL)
        if urlsplit(self.path).path == "/wp-admin/admin-ajax.php":
            return self._ajax(parse_qs(data))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
