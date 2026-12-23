#!/usr/bin/env python3
"""WordPress plugins: Pay with Contact Form 7, Outranking, Track Geolocation (CF7), Kalles Addons.

LOT427_PRODUCT: pay | outranking | trackgeo | kalles
LOT427_MODE:    vuln | patched
LOT427_VARIANT: "" | catchall (same answer to every request) | readme (vuln build, only the readme
                answers) | asset (kalles: no readme) | libs (kalles: only bundled library assets)
                | stale (kalles: readme announces the fixed release, an asset keeps an old ver=)
                | other (another product)
LOT427_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT427_PRODUCT", "pay")
VULN = os.environ.get("LOT427_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT427_VARIANT", "")
PREFIX = os.environ.get("LOT427_PREFIX", "")

LOG = """Array
(
    [mc_gross] => 3.00
    [payer_id] => NOCTISPAYER
    [payment_status] => Pending
    [txn_type] => web_accept
)
"""

# slug, readme file, title, vulnerable version, fixed version
READMES = {
    "pay": ("pay-with-contact-form-7", "README.txt", "Pay with Contact Form 7", "1.0.4", "1.0.5"),
    "outranking": ("outranking", "README.txt", "Outranking Plugin Options", "1.1.3", "1.1.4"),
    "trackgeo": ("track-geolocation-of-users-using-contact-form-7", "readme.txt",
                 "Track Geolocation Of Users Using Contact Form 7", "3.0.2", "3.0.3"),
    "kalles": ("kalles-addons", "readme.txt", "Kalles Addons", "1.0.6", "1.0.7"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, LOG + '{"ranking":true,"code":"empty_data"}')
        if VARIANT == "other" or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        slug, readme, title, old, new = READMES[PRODUCT]
        version = old if VULN else new
        if VARIANT == "stale":
            version = new
        base = f"/wp-content/plugins/{slug}/"

        if path == base + readme and VARIANT not in ("asset", "libs"):
            return self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {version}\n\n== Description ==\n")
        if VARIANT == "readme":
            return self._send(404, "Not found")

        if PRODUCT == "pay" and VULN and path == base + "admin/partials/PaypalResponse.txt":
            return self._send(206, LOG)
        if PRODUCT == "outranking":
            if path == "/wp-json/outranking/v1/is-plugin-installed" and self.command == "GET":
                return self._send(200, '{"ranking":true}', "application/json")
            if path == "/wp-json/outranking/v1/selective-update" and self.command == "POST" and body == "{}":
                if VULN:
                    return self._send(400, '{"code":"empty_data","message":"All fields are required.",'
                                      '"data":{"status":400}}', "application/json")
                return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
        if PRODUCT == "trackgeo" and path == "/wp-admin/admin-post.php":
            q = parse_qs(url.query)
            if VULN and q.get("export_csv") and q.get("post_type") == ["cfgeozw_data"]:
                return self._send(200, "Name,Email\n", "text/csv; charset=UTF-8",
                                  [("Content-Disposition", "attachment; filename=cfgeo-export-2026-12-23-10-00-00.csv")])
            return self._send(200 if VULN else 403, "")
        if PRODUCT == "kalles" and path == "/":
            html = ('<link href="/wp-content/themes/kalles/style.css?ver=1.0.0">'
                    f'<script src="{base}assets/vendor/swiper/swiper.min.js?ver=1.0.1"></script>\n'
                    f'<script src="{base}assets/js/jquery.countdown.js?ver=1.0.2"></script>\n')
            if VARIANT == "stale":
                html += f'<script src="{base}assets/js/main.js?ver={old}"></script>\n'
            if VARIANT != "libs":
                html += f'<link href="{base}assets/css/kalles-addons.css?ver={version}" rel="stylesheet">\n'
            return self._send(200, html, "text/html")
        return self._send(404, "Not found")

    do_GET = do_POST = do_HEAD = _handle


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
