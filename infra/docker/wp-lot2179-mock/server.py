#!/usr/bin/env python3
"""WordPress mock for PGS Core, Simply Schedule Appointments and Advanced Ads (MOCK_PRODUCT)."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "advanced-ads")
# vuln | patched | other (another site) | catchall (same page everywhere) | assets | libs | coregen | noposts | legacy (1.x, fixed method list)
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PRODUCTS = {
    "pgs-core": ("pgs-core", "PGS Core", "5.8.0", "5.9.0"),
    "ssa": ("simply-schedule-appointments", "Appointment Booking Calendar - Simply Schedule Appointments Booking Plugin",
            "1.6.8.5", "1.6.8.7"),
    "advanced-ads": ("advanced-ads", "Advanced Ads", "2.0.12", "2.0.13"),
}
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = FIXED_VERSION if MODE == "patched" else VULN_VERSION


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _ad_select(self, form):
        method = form.get("ad_method", [""])[0]
        ad_id = form.get("ad_id", [""])[0]
        if MODE == "legacy":
            reply = {"status": "error", "message": "No valid ID or METHOD found."}
        elif MODE == "patched" and method not in ("ad", "group", "placement", "id"):
            reply = {"status": "error", "message": "The method is not allowed to render."}
        elif method == "title" and ad_id == "2" and MODE != "noposts":
            reply = {"status": "success", "item": "Sample \"Page\"", "id": ad_id, "method": method,
                     "ads": [], "blog_id": 1}
        elif method in ("ad", "group", "placement", "id", "title"):
            reply = {"status": "error", "message": "No displayable ad found for privacy settings."}
        else:
            reply = {"status": "error", "message": "No valid ID or METHOD found."}
        self._send(200, json.dumps(reply, separators=(",", ":")), "application/json")

    def _route(self):
        u = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace")) if length else {}
        if MODE == "catchall":
            return self._send(200, f"<html>{TITLE} === {TITLE} === Stable tag: 1.0.0 "
                                   "No valid ID or METHOD found.</html>")
        path = u.path
        if PREFIX:
            if not path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            path = path[len(PREFIX):]
        if MODE == "other":
            return self._send(200 if path == "/" else 404, "<html><body>Another site</body></html>")

        if PRODUCT == "advanced-ads" and path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            if form.get("action") == ["advads_ad_select"]:
                return self._ad_select(form)
            return self._send(400, "0")

        if path == f"/wp-content/plugins/{SLUG}/readme.txt":
            if MODE in ("assets", "libs", "coregen"):
                return self._send(404, "Not found")
            return self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n", "text/plain")

        if PRODUCT == "pgs-core" and path == "/":
            base = f"{PREFIX}/wp-content/plugins/pgs-core"
            tags = f'<link href="{PREFIX}/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2">'
            if MODE == "assets":
                tags += (f'<link href="{base}/css/pgs-core.css?ver={VERSION}">'
                         f'<script src="{base}/js/pgs-core.js?ver={VERSION}"></script>')
            if MODE == "coregen":
                tags = ('<meta name="generator" content="WordPress 5.8.1">'
                        f'<link href="{base}/css/pgs-core.css?ver=5.8.1">'
                        f'<script src="{base}/js/pgs-core.js?ver=5.8.1"></script>')
            if MODE == "libs":
                tags += (f'<link href="{base}/css/select2.min.css?ver=4.0.3">'
                         f'<script src="{base}/js/select2.min.js?ver=4.0.3"></script>'
                         f'<script src="{base}/js/jquery.magnific-popup.js?ver=1.1.0"></script>')
            return self._send(200, f"<html><head>{tags}</head><body>Shop</body></html>")

        if path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        return self._send(404, "Not found")

    do_GET = do_POST = _route


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
