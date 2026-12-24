#!/usr/bin/env python3
"""WordPress mock for the lot 2136 tests (CVE-2025-11086 / 11521 / 12497). Nothing is included, downloaded or created.

LOT2136_PRODUCT: auxin | astra | academy. LOT2136_MODE: vuln | patched.
LOT2136_VARIANT: other (no plugin), notoken (no page shows a portfolio grid), assets (Academy Pro without readme),
libs (only bundled libraries carry version numbers), installed (Astra firewall already set up),
catchall (every path and action answers the same page).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT2136_PRODUCT", "")
VULN = os.environ.get("LOT2136_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2136_VARIANT", "")
NONCE = "45182866ff"
CATCHALL = ("<html><body>Invalid path scheme detected. api_url_missing API url not found in the POST request "
            "template file is not valid</body></html>")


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
        if PRODUCT == "astra" and action == "Astra_install":
            if not VULN:
                return self._send(400, "0")
            if VARIANT == "installed":
                return self._send(200, '{"success":true,"error_code":"","error":"","errors":[],'
                                       '"activity":["Astra Security is already installed"]}')
            return self._send(200, '{"success":false,"error_code":"api_url_missing","error":"API url not found in '
                                   'the POST request","errors":[],"activity":[]}')
        if PRODUCT == "auxin" and action == "aux_recent_portfolio_filter_content":
            if params.get("n", [""])[0] != NONCE:
                return self._send(403, '{"success":false,"data":"Nonce check failed!"}', "application/json")
            if params.get("args[template_part_file]", [""])[0] != "recent-portfolio":
                return self._send(200, '{"success":false,"data":"template file is not valid."}', "application/json")
            if "://" in params.get("args[extra_template_path]", [""])[0]:
                if VULN:
                    return self._send(200, "Invalid path scheme detected.", "text/plain")
                return self._send(200, '{"success":false,"data":"Invalid path scheme."}', "application/json")
            return self._send(200, '{"success":true,"data":""}', "application/json")
        return self._send(400, "0")

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, CATCHALL)
        if VARIANT == "other":
            return self._send(404, "Not found")
        if url.path == "/wp-admin/admin-ajax.php":
            return self._ajax(parse_qs(url.query))
        if PRODUCT == "auxin":
            if url.path == "/wp-content/plugins/auxin-portfolio/README.txt":
                ver = "2.3.10" if VULN else "2.3.12"
                return self._send(200, "=== Premium Portfolio Features for Phlox theme ===\nStable tag: %s\n" % ver,
                                  "text/plain")
            if url.path == "/":
                return self._send(200, '<html><body><a href="/works/">Works</a></body></html>')
            if url.path == "/works/" and VARIANT != "notoken":
                return self._send(200, '<html><body><div class="aux-isotope" data-taxonomy="portfolio-filter" '
                                       'data-n="%s"></div></body></html>' % NONCE)
        if PRODUCT == "academy":
            ver = "3.3.7" if VULN else "3.3.9"
            if url.path == "/wp-content/plugins/academy-pro/readme.txt" and VARIANT not in ("assets", "libs"):
                return self._send(200, "=== Academy LMS Pro ===\nStable tag: %s\n" % ver, "text/plain")
            if url.path == "/":
                own = "" if VARIANT == "libs" else (
                    '<script src="/wp-content/plugins/academy-pro/assets/build/frontendCommon.%s.js?ver=1700000000"></script>' % ver)
                return self._send(200, '<html><head><link rel="stylesheet" href="/wp-content/plugins/academy-pro/'
                                       'assets/lib/plyr.3.0.1.css?ver=3.0.1"><script src="/wp-includes/js/jquery.js?ver=6.8">'
                                       '</script>%s</head><body>Courses</body></html>' % own)
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("utf-8", "replace")
        if VARIANT == "catchall":
            return self._send(200, CATCHALL)
        if urlsplit(self.path).path == "/wp-admin/admin-ajax.php" and VARIANT != "other":
            return self._ajax(parse_qs(data))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
