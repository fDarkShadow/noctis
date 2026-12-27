#!/usr/bin/env python3
"""WordPress plugin mock of lot 5074.

HVP_PATH     when set, only serve that page (HVP_BODY, HVP_CT) under HVP_PREFIX: the readme version
             hosts of CVE-2024-43255, -43276, -43279 and -43303. Otherwise the Cryptocurrency Widgets
             table request of CVE-2024-43304:

CCW_MODE     vuln (2.8.0: draw returned as sent) or patched (2.8.1: draw cast to an integer)
CCW_PREFIX   directory WordPress lives under (default "")
CCW_VARIANT  "" widget on the home page; "subpage" widget on a page found through the REST API;
             "nowidget" no page shows the table; "echo" a catch-all echoing every request;
             "other" another plugin's readme and no widget; "redirect" the site root redirects to /site/
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("CCW_MODE", "patched") == "vuln"
PREFIX = os.environ.get("CCW_PREFIX", "")
VARIANT = os.environ.get("CCW_VARIANT", "")
PAGE = os.environ.get("HVP_PATH", "")
NONCE = "f8ec42be23"
HOME = "/site" if VARIANT == "redirect" else PREFIX
AJAX = "http://mock%s/wp-admin/admin-ajax.php" % HOME
SCRIPT = ('<script>var ccpw_js_objects = {"ajax_url":"%s","wp_nonce":"%s"};</script>'
          % (AJAX.replace("/", "\\/"), NONCE))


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
        if PAGE:
            if url.path == os.environ.get("HVP_PREFIX", "") + PAGE:
                return self._send(200, os.environ.get("HVP_BODY", ""), os.environ.get("HVP_CT", "text/plain"))
            return self._send(404, "Not found")
        query = parse_qs(url.query)
        if VARIANT == "echo":
            return self._send(200, "You asked for " + self.path)
        if VARIANT == "redirect" and url.path == "/":
            self.send_response(301)
            self.send_header("Location", "/site/")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if not url.path.startswith(HOME + "/"):
            return self._send(404, "Not found")
        path = url.path[len(HOME):]
        if path == "/wp-content/plugins/cryptocurrency-price-ticker-widget/readme.txt":
            if VARIANT == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            version = "2.8.0" if VULN else "2.8.1"
            return self._send(200, "=== Cryptocurrency Widgets - Price Ticker & Coins List ===\nStable tag: %s\n" % version,
                              "text/plain")
        if path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            pages = []
            if VARIANT == "subpage":
                pages = [{"link": "http://mock%s/?page_id=5" % PREFIX,
                          "content": {"rendered": '<div id="ccpw-coinslist_wrapper"></div>'}}]
            return self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if path == "/":
            widget = VARIANT in ("", "redirect") or (VARIANT == "subpage" and query.get("page_id") == ["5"])
            return self._send(200, "<html><body>Prices" + (SCRIPT if widget else "") + "</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if VARIANT == "echo":
            return self._send(200, "You sent " + raw)
        if self.path != HOME + "/wp-admin/admin-ajax.php" or VARIANT == "other":
            return self._send(404, "Not found")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if form.get("action") != "ccpw_get_coins_list":
            return self._send(400, "0")
        if form.get("nonce") != NONCE:
            return self._send(200, '{"draw":1,"recordsTotal":1,"recordsFiltered":1,"data":[],"error":"nonce_failed"}')
        draw = form.get("draw", "1")
        if not VULN:
            digits = draw[:len(draw) - len(draw.lstrip("0123456789"))]
            draw = digits or "1"
        reply = {"draw": draw, "recordsTotal": "1000", "recordsFiltered": 10, "data": []}
        self._send(200, json.dumps(reply, separators=(",", ":")).replace("/", "\\/"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
