#!/usr/bin/env python3
"""WordPress plugin mock for lot 6462.

MOCK_CASE: unify | wp-social | guest-support | helloprint | zigaform.
MOCK_MODE: vuln, patched, versiononly (old readme, probed route not reachable), stale (fixed release, Stable tag
lagging behind), other (another plugin), catchall (every URL answers 200 with the same page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

CASE = os.environ.get("MOCK_CASE", "")
MODE = os.environ.get("MOCK_MODE", "patched")
NONCE = "1a2b3c4d5e"
PLUGINS = {  # slug, readme file, title line, affected release, fixed release
    "unify": ("unify", "readme.txt", "== Unify ==", "3.4.9", "3.4.10"),
    "wp-social": ("wp-social", "readme.txt", "=== Wp Social Login and Register Social Counter ===", "3.1.3", "3.1.4"),
    "guest-support": ("guest-support", "readme.txt", "# Guest Support - Complete customer support ticket system", "1.2.3", "1.3.0"),
    "helloprint": ("helloprint", "README.txt", "=== Print products from Helloprint ===", "2.1.2", "2.1.3"),
    "zigaform": ("zigaform-calculator-cost-estimation-form-builder-lite", "readme.txt",
                 "=== Zigaform - Price Calculator & Cost Estimation Form Builder Lite ===", "7.6.5", "7.6.7"),
}
HELLOPRINT = "/helloprint/v1/complete_order_from_helloprint_callback"
SOCIAL = "/wslu/v1/check_cache/"
JSON = "application/json; charset=UTF-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        if url.path.startswith("/wp-json/"):
            return url.path[len("/wp-json"):]
        if url.path == "/":
            return parse_qs(url.query).get("rest_route", [""])[0]
        return ""

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html>Welcome</html>")
        path = urlsplit(self.path).path
        slug, readme, title, old, fixed = PLUGINS[CASE]
        if path == f"/wp-content/plugins/{slug}/{readme}":
            if MODE == "other":
                title = "=== Another Plugin ==="
            new = MODE in ("patched", "stale")
            version = fixed if new else old
            tag = old if MODE == "stale" else version
            return self._send(200, f"{title}\nStable tag: {tag}\n\n== Changelog ==\n\n= {version} =\n* notes\n", "text/plain")
        probed = MODE in ("vuln", "patched", "stale")
        if CASE == "helloprint" and probed and self._route() == HELLOPRINT:
            if MODE == "vuln":
                return self._send(200, "false", JSON)
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that."}', JSON)
        if CASE == "zigaform" and probed and self.path == "/":
            return self._send(200, '<script src="/wp-content/plugins/%s/x.js"></script>\n<script>var rockfm_vars = '
                              '{"url_site":"http:\\/\\/x","ajax_nonce":"%s"};</script>' % (slug, NONCE))
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        if MODE == "catchall":
            return self.do_GET()
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE not in ("vuln", "patched", "stale"):
            return self._send(404, "Not found", "text/plain")
        vuln = MODE == "vuln"
        form = parse_qs(data)
        if CASE == "wp-social" and self._route().startswith(SOCIAL):
            if vuln:
                return self._send(200, '{"msg":"error","success":false}', JSON)
            return self._send(401, '{"code":"rest_forbidden","message":"You do not have permission."}', JSON)
        if CASE == "guest-support" and form.get("guest_support_handler") == ["ajax"] and form.get("request") == ["get_users"]:
            if vuln:
                return self._send(200, '"<div class=\\"item message\\">No user found.<\\/div>"')
            return self._send(200, '"Security verification failed."')
        if (CASE == "zigaform" and urlsplit(self.path).path == "/wp-admin/admin-ajax.php"
                and form.get("action") == ["rocket_front_payment_seesummary"] and form.get("zgfm_security") == [NONCE]):
            if vuln:
                return self._send(200, '{"show_summary_title":"Order summary","show_summary":"<table><\\/table>"}')
            return self._send(200, '{"success":false,"error":"Record not found"}', JSON)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
