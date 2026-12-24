#!/usr/bin/env python3
"""WooCommerce Payment Gateway for Saferpay mock (CVE-2025-48317).

SAFERPAY_MODE  vuln     the pages REST route prints errors/<o>.log with "o" unfiltered
               patched  "o" is reduced to a file name
               norender vulnerable release with no page holding the shortcode
               logall   every pages request returns log lines, whatever "o" says
               other    another plugin's readme
               catchall every request returns log lines
"""
import json
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SAFERPAY_MODE", "patched")
README = "/wp-content/plugins/woocommerce-payment-gateway-for-saferpay/readme.txt"
LOG = "2025-11-18 04:26:46 startup archives unpack\n2025-11-18 04:26:46 install bzip2:amd64 <none> 1.0.8-6\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, LOG)
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == README:
            name = "Other Gateway" if MODE == "other" else "WooCommerce Payment Gateway for Saferpay"
            tag = "0.5.0" if MODE == "patched" else "0.4.10"
            self._send(200, f"=== {name} ===\nContributors: x\nStable tag: {tag}\n")
        elif url.path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            o = query.get("o", [""])[0]
            out = ""
            if MODE == "logall" or (MODE in ("vuln", "other") and posixpath.normpath("/var/www/html/wp-content/plugins/woocommerce-payment-gateway-for-saferpay/errors/" + o + ".log") == "/var/log/dpkg.log"):
                out = LOG
            self._send(200, json.dumps([{"content": {"rendered": f"<p>{out}</p>\n"}}]), "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
