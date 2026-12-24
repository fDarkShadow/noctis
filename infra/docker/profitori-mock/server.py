#!/usr/bin/env python3
"""WordPress + Profitori mock: plugin readme and the stocktend_object REST route.

PROFITORI_MODE:
  vuln        2.1.1.3, route answers anonymous getNucleus (pretty permalinks)
  vuln_tag10  2.1.1.2, whose readme Stable tag is 1.0 like most releases
  first       2.0.6.0 (tag 1.0): affected, but getNucleus would be a save, so a POST is a failure
  vuln_plain  same, only reachable through ?rest_route=
  no_route    2.1.1.3 readme present, REST route unavailable (version finding)
  patched     hypothetical fixed release 2.1.2.0, route refuses anonymous callers
  old         2.0.5.2 (tag 1.0), before the affected range
  other       WordPress without the plugin
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PROFITORI_MODE", "patched")
VERSION = {"patched": "2.1.2.0", "old": "2.0.5.2", "first": "2.0.6.0", "vuln_tag10": "2.1.1.2"}.get(MODE, "2.1.1.3")
STABLE = "1.0" if MODE in ("old", "first", "vuln_tag10") else VERSION
README = f"""=== The E-Commerce ERP: Purchasing, Inventory, Fulfillment ===
Contributors: profitori
Tags: ERP, stock control
Stable tag: {STABLE}

Profitori extends WooCommerce.

== Changelog ==

= {VERSION} =
* Release
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ctype):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/profitori/readme.txt" and MODE != "other":
            self.send(200, README, "text/plain")
        else:
            self.send(404, "Not Found", "text/html")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = "/stocktend/v1/stocktend_object"
        pretty = url.path == "/wp-json" + route and MODE != "vuln_plain"
        plain = url.path == "/index.php" and query.get("rest_route") == [route]
        if not (pretty or plain) or MODE in ("no_route", "old", "other"):
            self.send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
        elif MODE == "patched":
            self.send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
        elif query.get("msgToServer") == ["getNucleus"] and json.loads(body or b"{}").get("plexquests") == []:
            self.send(200, '[{"__is_prelude":true,"Configuration":1}]', "application/json")
        else:
            self.send(200, "[]", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer, int(os.environ.get("HTTP_PORT", "80")), int(os.environ.get("HTTPS_PORT", "443")))
