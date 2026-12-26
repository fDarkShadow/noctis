#!/usr/bin/env python3
"""Lot 4122 WordPress mock. LOT_PRODUCT picks the plugin, LOT_MODE vuln|patched, LOT_VARIANT a special case."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")

# product: (folder, readme name, vulnerable version, fixed version)
PLUGINS = {
    "activedemand": ("activedemand", "ActiveDEMAND", "0.2.41", "0.2.42"),
    "orderconvo": ("admin-and-client-message-after-order-for-woocommerce", "OrderConvo", "12.4", "15.1"),
    "zdownloads": ("z-downloads", "Z-Downloads", "1.11.3", "1.11.4"),
    "bpcover": ("bp-cover", "BuddyPress Cover", "2.1.4.2", "2.1.5"),
    "wishlist": ("wishlist-member-x", "WishList Member X", "3.25.1", "3.26.7"),
}


class Handler(BaseHTTPRequestHandler):
    prefix = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _missing(self):
        self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method."}')

    def _handle(self, form):
        if VARIANT == "prefixed":
            self.prefix = "\n"
        if VARIANT == "other":
            return self._send(200, "<html><title>Blog</title></html>", "text/html")
        folder, name, old, new = PLUGINS[PRODUCT]
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path == f"/wp-content/plugins/{folder}/readme.txt":
            if VARIANT in ("assets", "libs"):
                return self._missing()
            return self._send(200, f"=== {name} ===\nStable tag: {old if VULN else new}\n", "text/plain")
        if url.path == "/" and not route and VARIANT in ("assets", "libs"):
            base = f"/wp-content/plugins/{folder}/assets/js"
            if VARIANT == "libs":
                src = f"{base}/select2.min.js?ver=3.5.4"
            else:
                src = f"{base}/wishlist.min.js?ver={old if VULN else new}"
            return self._send(200, f'<html><script src="{src}"></script></html>', "text/html")
        # "version" keeps the old readme but closes the active route, so only the version test fires
        live = VULN and VARIANT != "version"
        if PRODUCT == "activedemand" and route == "/activedemand/v1/create-post" and self.command == "POST":
            if not live:
                return self._missing()
            key = "Invalid request" if "api_key[]" in form else "Invalid Api Key"
            return self._send(200, '{"error":1,"message":"%s"}' % key)
        if PRODUCT == "orderconvo" and route == "/wooconvo/v1/get-admin-meta":
            if not live:
                return self._send(401, '{"code":"rest_forbidden","message":"Authentication required."}')
            return self._send(200, '{"success":true,"data":"[{\\"id\\":\\"enable_msg_count_display\\"}]"}')
        if PRODUCT == "bpcover" and url.path == "/wp-admin/admin-ajax.php":
            if not live or parse_qs(url.query).get("action") != ["bp_caver_avatar_handle_upload"]:
                return self._send(400, "0", "text/html")
            message = "Echec : aucune image" if VARIANT == "translated" else "Upload Failed! No image sent"
            return self._send(200, self.prefix + '["0","%s"]' % message, "text/html")
        return self._missing()

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self._handle(parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
