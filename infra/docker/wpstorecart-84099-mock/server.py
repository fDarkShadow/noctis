#!/usr/bin/env python3
# Mock for CVE-2026-84099 — wpStoreCart plugins/wpsc-membership-pro/paypal.php, replies observed with the 5.0.7 zip.
#
# WSC_MODE    vuln (PHP 5: "Could not connect") | patched (add-on removed, 404)
# WSC_PHP     "7": the add-on answers 200 with an empty body (version result only)
# WSC_VERSION version announced by readme.txt
# WSC_PREFIX  optional directory WordPress lives under, e.g. /wordpress
# WSC_PRODUCT "other": another plugin's readme under the same path
# WSC_ECHO    "1": the script answers the message to any request (not a proof)
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WSC_MODE", "patched") == "vuln"
PHP = os.environ.get("WSC_PHP", "5")
VERSION = os.environ.get("WSC_VERSION", "5.0.7" if VULN else "5.0.8")
PREFIX = os.environ.get("WSC_PREFIX", "")
TITLE = "Some Other Plugin" if os.environ.get("WSC_PRODUCT") == "other" else "IDB Ecommerce (wpStoreCart 5)"
ECHO = os.environ.get("WSC_ECHO") == "1"
MESSAGE = "Could not connect: mysqlphp_network_getaddresses: getaddrinfo failed: Name or service not known"
ADDON = PREFIX + "/wp-content/plugins/wpstorecart/plugins/wpsc-membership-pro/paypal.php"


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
        path = urlsplit(self.path).path
        if path == PREFIX + "/wp-content/plugins/wpstorecart/readme.txt":
            return self._send(200, f"=== {TITLE} ===\nContributors: jquindlen\nStable tag: {VERSION}\n\n"
                                   f"== Changelog ==\n\n= {VERSION} =\n* Release.\n", "text/plain")
        if path == ADDON and (VULN or ECHO):
            return self._send(200, MESSAGE if ECHO else "")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0)).decode("latin-1")
        form = parse_qs(body)
        if urlsplit(self.path).path != ADDON or not (VULN or ECHO):
            return self._send(404, "Not found")
        try:
            value = base64.b64decode(form.get("membershipOptions", [""])[0])
        except ValueError:
            value = b""
        deserialized = form.get("isclicked") == ["x"] and b'"databasehost"' in value and b".invalid" in value
        return self._send(200, MESSAGE if ECHO or (deserialized and PHP == "5") else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
