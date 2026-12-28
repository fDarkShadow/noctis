#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPM_MODE", "patched")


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
        base = "/wp-content/plugins/mollie-payments-for-woocommerce"
        if MODE == "catchall":
            return self._send(200, "<html>You asked for %s</html>" % self.path)
        if path == base + "/readme.txt" and MODE != "other":
            tag = "7.8.0" if MODE == "patched" else "7.7.0"
            return self._send(200, "=== Mollie Payments for WooCommerce ===\nStable tag: %s\n" % tag, "text/plain")
        if path == base + "/vendor/mollie/mollie-api-php/examples/initialize.php":
            full = "/var/www/html" + base + "/vendor/mollie/mollie-api-php/examples"
            if MODE == "vuln":
                return self._send(200, "<br />\n<b>Warning</b>:  require_once(%s/../vendor/autoload.php): Failed to "
                                  "open stream: No such file or directory in <b>%s/initialize.php</b> on line "
                                  "<b>9</b><br />\n" % (full, full))
            if MODE == "blocked":
                return self._send(403, "Forbidden")
        self._send(404, "Not found")


    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
