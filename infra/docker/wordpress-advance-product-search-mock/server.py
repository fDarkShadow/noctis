#!/usr/bin/env python3
"""Advance Product Search mock for CVE-2026-56070.
Modes (THAPS_MODE): vuln (1.4.4), norest (1.4.4, REST API closed), patched (1.4.5), other."""
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("THAPS_MODE", "patched")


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

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            self._send(404, "Not found")
        elif url.path == "/wp-content/plugins/th-advance-product-search/README.txt":
            version = "1.4.5" if MODE == "patched" else "1.4.4"
            self._send(200, "====== Advance Product Search- Voice & Ajax Search for WooCommerce ========\n"
                            "Stable tag: %s\n" % version, "text/plain")
        elif url.path == "/wp-admin/admin-ajax.php":
            query = parse_qs(url.query)
            if query.get("action", [""])[0] != "thaps_ajax_get_search_value":
                self._send(400, "0")
            elif MODE == "vuln" and "'/**/OR/**/7=7/**/OR/**/'a'='b" in query.get("match", [""])[0]:
                self._send(200, '{"suggestions":[{"value":"Product","type":"heading"},{"value":"Blue Shirt","id":11,'
                                '"url":"http:\\/\\/shop\\/product\\/blue-shirt\\/","type":"product"}]}', "application/json")
            else:
                self._send(200, '{"suggestions":[{"value":"Product","type":"heading"},'
                                '{"value":"No Result Found","type":"no-result"}]}', "application/json")
        elif url.path == "/" and "rest_route" in parse_qs(url.query):
            term = parse_qs(url.query).get("search", [""])[0]
            if MODE == "norest":
                self._send(401, '{"code":"rest_login_required"}', "application/json")
            elif MODE == "vuln" and "'/**/OR/**/7=7/**/OR/**/'a'='b" in term:
                self._send(200, '[{"id":1}]', "application/json")
            else:
                self._send(200, "[]", "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
