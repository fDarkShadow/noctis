#!/usr/bin/env python3
"""OrderConvo (CVE-2025-10162) mock.

vuln: the REST download route needs no login and reads order_id as a folder name (before 15.0).
patched: the route asks for a login (15.1 and later behaviour). LOT_VARIANT: auth (15.1: login needed, version
still affected), oldreadme (15.0 readme layout), catchall (passwd returned whatever is asked), other (another plugin's site)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
README = "/wp-content/plugins/admin-and-client-message-after-order-for-woocommerce/readme.txt"


def route(path, query):
    if VARIANT == "other":
        return 404, "Not found", "text/html"
    if VARIANT == "catchall":
        if query.get("rest_route") == "/wooconvo/v1":
            return 200, '{"namespace":"wooconvo\\/v1","routes":{}}', "application/json"
        return 200, PASSWD, "text/plain"
    auth_only = VARIANT in ("auth", "oldreadme") or not VULN
    if path == README:
        if VARIANT == "oldreadme":  # header and markdown Stable tag of releases 13.5 to 15.0
            return 200, "===Admin and Customer Messages After Order for WooCommerce: OrderConvo===\n**Stable tag**: 15  \n", "text/plain"
        ver = "15.1" if VARIANT == "auth" else ("14.0" if VULN else "15.2")
        return 200, "=== OrderConvo - Vendor & Customer Messages After Orders ===\nStable tag: %s\n" % ver, "text/plain"
    route_name = query.get("rest_route", "")
    if path == "/" and route_name == "/wooconvo/v1":
        return 200, '{"namespace":"wooconvo\\/v1","routes":{}}', "application/json"
    if path == "/" and route_name == "/wooconvo/v1/download-file":
        if auth_only:
            return 401, '{"code":"rest_forbidden","message":"Authentication required."}', "application/json"
        if query.get("order_id", "").endswith("../etc") and query.get("filename") == "passwd":
            return 200, PASSWD, "text/plain"
        return 200, '{"success":false,"data":{"message":"Invalid file path"}}', "application/json"
    return 404, "Not found", "text/html"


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

    def do_GET(self):
        url = urlsplit(self.path)
        code, body, ct = route(url.path, {k: v[0] for k, v in parse_qs(url.query).items()})
        self._send(code, body, ct)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
