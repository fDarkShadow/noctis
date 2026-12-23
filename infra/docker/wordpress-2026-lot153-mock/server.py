#!/usr/bin/env python3
"""WordPress plugins: Rest Routes, Uix UserCenter, Icollect, Addify Custom User Registration Fields.

LOT153_PRODUCT: restroutes | uix | icollect | addify
LOT153_MODE:    vuln | patched
LOT153_VARIANT: "" | catchall (same answer to every request) | changed (icollect: password changed)
                | readme (addify: readme.txt only) | nouser (uix: no user 1)
LOT153_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT153_PRODUCT", "restroutes")
VULN = os.environ.get("LOT153_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT153_VARIANT", "")
PREFIX = os.environ.get("LOT153_PREFIX", "")

FORGED = "Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpZCI6MSwiYXBpa2V5IjoiZmUwMDdhNjgxMGI1MDFiNTFiNWY3MzMyNzFlNTdlNjkifQ.FP-iU087tfEGX271RD4DWjiUb7n9SPkqODIEA-vkFLY"
CATCHALL = {
    "restroutes": (200, '["wp_posts"] "ID" "post_title"'),
    "uix": (200, '{"error":"Signature verification failed","code":401}'),
    "icollect": (200, '{"result":1,"code":"PASSWORD_ERROR","data":{"plugin":"1.0.0"}}'),
    "addify": (200, "<html>registration</html>"),
}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def _route(self, body):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(*CATCHALL[PRODUCT])
        path = url.path
        if not path.startswith(PREFIX):
            return self._send(404, "Not found", "text/plain")
        path = path[len(PREFIX):]
        query = dict(p.split("=", 1) for p in url.query.split("&") if "=" in p)
        if PRODUCT == "restroutes" and path == "/" and "rest_route" in query:
            return self._rest_routes(unquote(query["rest_route"]))
        if PRODUCT == "uix" and path == "/wp-admin/admin-ajax.php" and parse_qs(body).get("action") == ["updateuser_action"]:
            # patched: a per-site key, so the built-in one no longer verifies
            if VULN and self.headers.get("Authorization") == FORGED:
                if VARIANT == "nouser":
                    return self._send(200, '{"error":"Unauthorized","code":401}')
                return self._send(403, "-1", "text/html")
            return self._send(200, '{"error":"Signature verification failed","code":400}')
        if PRODUCT == "icollect" and path == "/" and query.get("publicType") == "version" and body:
            password = "icollect" if VULN and VARIANT != "changed" else "kv81-Qx7-unique"
            if parse_qs(body).get("password") != [password]:
                return self._send(200, '{"result":0,"code":"PASSWORD_ERROR","data":"password error","message":""}')
            return self._send(200, '{"result":1,"code":0,"data":{"php":"8.3","plugin":"1.0.0","wp":"6.8"},"message":""}')
        if PRODUCT == "addify":
            base = "/wp-content/plugins/user-registration-plugin-for-woocommerce/"
            version = "2.2.3" if VULN else "2.2.4"
            if path == base + "changelog.txt" and VARIANT != "readme":
                return self._send(200, "*** Custom User Registration Fields Changelog ***\n\n"
                                  "2026-01-10 - version 2.1.2\n* Compatible with WooCommerce version 9.3.3\n\n2026-08-20 - version %s\n* Fix.\n" % version, "text/plain")
            if path == base + "readme.txt" and VARIANT == "readme":
                return self._send(200, "=== Custom User Registration Fields ===\nStable tag: %s\n" % version, "text/plain")
        self._send(404, "Not found", "text/plain")

    def _rest_routes(self, route):
        base = "/rest-routes/v2/custom-tables/tables"
        columns = '["ID","post_author","post_title"]'
        if route == base:
            return self._send(200, '["wp_aioseo_posts","wp_options","wp_posts","wp_users"]')
        if route.startswith(base + "/wp_posts"):
            rest = route[len(base + "/wp_posts"):]
            if not rest:
                return self._send(200, columns)
            # patched: the table name is validated against the table list
            if VULN and rest == "` WHERE 1337*3=4011#":
                return self._send(200, columns)
            if VULN and rest == "` WHERE 1337*3=4012#":
                return self._send(200, "[]")
        self._send(404, '{"code":"rest_no_route"}')

    def do_GET(self):
        self._route("")

    def do_POST(self):
        self._route(self._body())


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
