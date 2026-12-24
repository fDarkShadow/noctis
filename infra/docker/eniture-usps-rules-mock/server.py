#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected release, injectable; patched: fixed release; version: affected release without the injectable answer;
# other: another product; echo: every URL answers 200 and repeats the request.
MODE = os.environ.get("USPS_MODE", "patched")
VERSION = "1.3.6" if MODE == "patched" else "1.3.5"
README = "=== Small Package Quotes - USPS Edition ===\nStable tag: %s\n"
UNION = re.compile(r"^1 AND 1=0 UNION SELECT 1,CONCAT\(CHAR\(78,79,67,84,73,83\),(\d+)\*(\d+)\),3,CHAR\(123,125\),1,6,7$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlsplit(self.path)
        prefix = os.environ.get("USPS_PREFIX", "")
        if MODE == "echo":
            return self._send(200, "%s %s" % (self.path, form))
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == prefix + "/wp-content/plugins/small-package-quotes-usps-edition/readme.txt" and not os.environ.get("USPS_NO_README"):
            return self._send(200, README % VERSION, "text/plain")
        if url.path == prefix + "/wp-admin/admin-ajax.php" and form.get("action") == ["en_usps_edit_shipping_rule"]:
            if MODE == "patched":
                return self._send(200, '{"error":true,"message":"Unauthorized Access"}')
            m = UNION.match(form.get("edit_id", [""])[0])
            if MODE == "vuln" and m:
                return self._send(200, '{"rule_data":{"id":"1","name":"NOCTIS%d","type":"3","settings":"{}"},"product_tags_markup":""}'
                                  % (int(m.group(1)) * int(m.group(2))))
            return self._send(200, '{"rule_data":false,"product_tags_markup":""}')
        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
