#!/usr/bin/env python3
"""WordPress plugin endpoints for the Order Delivery Date, Motive and Divi contact form tests."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT57_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT57_PRODUCT", "")
NONCE = "1a2b3c4d5e"
PLAIN = os.environ.get("LOT57_PLAIN") == "1"  # plain permalinks: no /wp-json/


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT == "orddd" and url.path == "/wp-admin/admin-ajax.php" and query.get("download") == ["orddd_data.csv"]:
            return self._orddd(query.get("orderStatus", [""])[0])
        if PRODUCT == "motive" and not (PLAIN and url.path.startswith("/wp-json/")):
            route = url.path[len("/wp-json"):] if url.path.startswith("/wp-json/") else query.get("rest_route", [""])[0]
            if route.lower() == "/motive/info":
                return self._motive(route, "rest_route" in query)
        if PRODUCT == "cfefd" and url.path == "/":
            data = json.dumps({"ajaxURL": "http://example.test/wp-admin/admin-ajax.php", "ajaxNonce": NONCE}, separators=(",", ":"))
            return self._send(200, f"<html><script>var CFEFD_DiviContactFormExtender = {data};</script></html>")
        self._send(404, "Not found")

    def _orddd(self, status):
        if not VULN:  # capability check added: admin-ajax answers "0" for an unknown action
            return self._send(400, "0")
        if "UNION SELECT" in status and "1337*3=4011" in status:
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        self._send(200, "\ufeffOrder ID,Products,Billing Address\n", "application/x-msdownload",
                   {"Content-Disposition": "attachment; filename=orddd_data.csv"})

    def _motive(self, route, plain):
        # The token check compares the route case-sensitively; 1.38.3 adds a permission callback.
        if not VULN or route.startswith("/motive/"):
            return self._send(401, json.dumps({"error": "Unauthorized. Invalid or missed security token"}), "application/json")
        body = {"source": {"version": "1.38.2", "platform": {"name": "PHP"}, "software": {"name": "WooCommerce", "modules": {}}},
                "urls": {"check": "http://example.test/index.php?nocache=1&rest_route=%2Fmotive%2Fcheck" if plain
                         else "http://example.test/wp-json/motive/check?nocache=1"}}
        self._send(200, json.dumps(body, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if PRODUCT != "cfefd" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" \
                or data.get("action") != ["cfefd_remove_file"]:
            return self._send(400, "0")
        if data.get("_wpnonce") != [NONCE]:
            return self._send(200, json.dumps({"success": False, "data": "The security check failed."}, separators=(",", ":")), "application/json")
        name = data.get("file_name", [""])[0]
        if not VULN and name != os.path.basename(name):
            msg = "Invalid file removal request."
        else:
            msg = "Something went wrong. Please upload file again."
        self._send(200, json.dumps({"success": False, "data": msg}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
