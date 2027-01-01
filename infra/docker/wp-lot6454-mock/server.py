#!/usr/bin/env python3
"""Mock of four WordPress plugins (WP_PRODUCT), vulnerable or patched (WP_STATE).

Products: kiotviet, sce (Comment Edit Core), rankmath, gffl (g-FFL Cockpit, both CVEs).
WP_MODE: "" (the plugin), "other" (another plugin), "catchall" (every URL answers the same),
"subdir" (WordPress under /wp), "unset" (KiotViet never connected, no token), "nopost" (Comment
Edit Core with no post page, readme only), "proxy" (g-FFL behind a proxy that overwrites the
forwarding headers).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "kiotviet")
MODE = os.environ.get("WP_MODE", "")
VULN = os.environ.get("WP_STATE", "patched") == "vuln"
NONCE = "0123456789"
VENDOR_IP = "3.212.185.187"
PREFIX = "/wp" if MODE == "subdir" else ""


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

    def _json(self, code, obj):
        # WordPress escapes slashes in its JSON replies
        body = json.dumps(obj, separators=(",", ":")).replace("/", "\\/")
        self._send(code, body, "application/json; charset=UTF-8")

    def _route(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path = url.path
        if PREFIX:
            if not path.startswith(PREFIX + "/"):
                return None, None, query
            path = path[len(PREFIX):]
        return path, query.get("rest_route", [""])[0], query

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, '<html><body>{"success":true,"plugin_version":"1.0"}</body></html>')
        path, route, query = self._route()
        if path is None:
            return self._send(404, "Not found")
        if MODE == "other":
            if path.endswith("/readme.txt"):
                return self._send(200, "=== Hello Dolly ===\nStable tag: 1.0.0\n", "text/plain")
            return self._send(200, "<html><body>Just another WordPress site</body></html>")
        if PRODUCT == "kiotviet" and route == "/kiotviet-sync/v1":
            routes = {"/kiotviet-sync/v1": {"methods": ["GET"]}}
            key = "" if MODE == "unset" or not VULN else "/0a1b2c3d4e"
            routes["/kiotviet-sync/v1" + key + "/webhook"] = {"methods": ["POST"]}
            return self._json(200, {"namespace": "kiotviet-sync/v1", "routes": routes})
        if PRODUCT == "gffl" and route == "/fflcockpit/v1/server_status":
            if not VULN:
                return self._forbidden()
            return self._json(200, {"plugin": {"name": "FFL Cockpit", "version": "1.7.1"},
                                    "server": {"php_version": "8.3.6", "operating_system": "Linux"}})
        if PRODUCT == "rankmath" and path == "/wp-content/plugins/seo-by-rank-math/readme.txt":
            version = "1.0.271" if VULN else "1.0.272"
            return self._send(200, f"=== Rank Math SEO – AI SEO Tools ===\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "sce":
            if path == "/wp-content/plugins/simple-comment-editing/readme.txt":
                version = "3.1.0" if VULN else "3.2.0"
                return self._send(200, f"=== Comment Edit Core - Simple Comment Editing ===\nStable tag: {version}\n",
                                  "text/plain")
            cookie = self.headers.get("Cookie") or ""
            if path == "/" and MODE != "nopost" and query.get("p") == ["1"] and "SimpleCommentEditing" in cookie:
                return self._send(200, '<script id="simple-comment-editing-js-extra">\nvar simple_comment_editing = '
                                       '{"and":"and","ajax_url":"\\/wp-admin\\/admin-ajax.php","nonce":"%s",'
                                       '"timer_appearance":"words"};\n</script>' % NONCE)
        self._send(404, "Not found")

    def _forbidden(self):
        self._json(401, {"code": "rest_forbidden", "message": "Sorry, you are not allowed to do that.",
                         "data": {"status": 401}})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
        if MODE == "catchall":
            return self.do_GET()
        path, route, _ = self._route()
        if path is None or MODE == "other":
            return self._send(404, "Not found")
        if PRODUCT == "gffl" and route == "/fflcockpit/v1/status":
            claimed = self.headers.get("CF-Connecting-IP") or self.headers.get("X-Forwarded-For")
            if VULN and MODE != "proxy" and claimed == VENDOR_IP:
                return self._json(404, {"status": "No status available.", "plugin_version": "1.7.1"})
            return self._forbidden()
        if PRODUCT == "sce" and path == "/wp-admin/admin-ajax.php":
            if not VULN or form.get("action") != "sce_get_comment":
                return self._send(400, "0")
            if form.get("_ajax_nonce") != NONCE:
                return self._send(403, "-1")
            # a site that displays PHP errors prints warnings ahead of the JSON
            return self._send(200, "<br />\n<b>Warning</b>: Attempt to read property on null<br />\n"
                                   '{"success":true,"data":{"comment_text":"","comment_html":""}}')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
