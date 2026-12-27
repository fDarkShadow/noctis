#!/usr/bin/env python3
"""WPCafe readme, home page form token and reservation AJAX handler (CVE-2024-1855).

WPCAFE_MODE=vuln posts to the wpc_webhook address; patched sends nothing.
WPCAFE_VERSION is the version announced by the readme, WPCAFE_NAME its title; only 2.2.23 publishes and checks a token. Like the real plugin, the booking is
refused when the guest count differs from the number of seats, after the webhook was called.
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPCAFE_MODE", "patched") == "vuln"
VERSION = os.environ.get("WPCAFE_VERSION", "2.2.23")
NAME = os.environ.get("WPCAFE_NAME", "WPCafe - WooCommerce Restaurant Plugin")
NONCE = "fa67c3d6ce"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/wp-cafe/readme.txt":
            return self._send(200, "===%s===\nStable tag: %s\n" % (NAME, VERSION), "text/plain")
        if path == "/":
            nonces = {"wpc_check_for_submission_nonce": NONCE} if VERSION == "2.2.23" else {}
            data = json.dumps([json.dumps({"_nonces": nonces})])
            return self._send(200, "<html><script>var wpc_form_client_data = %s;</script></html>" % data)
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or form.get("action") != "wpc_check_for_submission":
            return self._send(400, "0")
        if VERSION == "2.2.23" and form.get("_wpc_nonce") != NONCE:
            return self._send(200, '{"success":false,"data":{"message":"Nonce verification failed!"}}', "application/json")
        url = form.get("wpc_webhook", "")
        if VULN and url.startswith("http://"):
            try:
                urllib.request.urlopen(url, data=b"first_name=&last_name=&email=&phone=", timeout=5).close()
            except OSError:
                pass
        seats = [s for s in form.get("wpc_booked_ids", "").split(",") if s]
        if form.get("wpc_visual_selection") == "1" and int(form.get("wpc_guest_count") or 0) != len(seats):
            return self._send(200, '{"success":false,"data":{"status_code":400}}', "application/json")
        return self._send(200, '{"success":true,"data":{"status_code":200,"invoice":"WPC-1"}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
