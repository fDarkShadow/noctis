#!/usr/bin/env python3
"""Shipment Tracker for Woocommerce (CVE-2025-24586): public order tracking page.

SHIPMENT_MODE      vuln (echoes ?order= raw, as 1.4.23) | patched (esc_attr, as 1.4.23.1)
SHIPMENT_PLAIN     "1": plain permalinks, the page is /?page_id=10 and only the REST search names it
Like WordPress, quotes in the parameter get a backslash.
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SHIPMENT_MODE", "patched") == "vuln"
PLAIN = os.environ.get("SHIPMENT_PLAIN", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/" and q.get("rest_route") == ["/wp/v2/pages"]:
            link = f"http://{self.headers.get('Host')}" + ("/?page_id=10" if PLAIN else "/shipment-tracking/")
            return self._send(200, json.dumps([{"link": link}]).replace("/", "\\/"), "application/json")
        if PLAIN:
            page = url.path == "/" and q.get("page_id") == ["10"]
        else:
            page = url.path == "/shipment-tracking/" or (url.path == "/" and q.get("pagename") == ["shipment-tracking"])
        if not page:
            return self._send(404, "<html>Not found</html>")
        value = q.get("order", [""])[0].replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
        if not VULN:
            value = html.escape(value)
        self._send(200, '<form class="bt_tracking_form" action="" method="post">'
                   '<input type="hidden" name="bt_tracking_form_nonce" value="0123456789">'
                   f'<input required type="text" value="{value}" name="bt_track_order_id" id="bt_track_order_id"></form>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
