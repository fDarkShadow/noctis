#!/usr/bin/env python3
"""WordPress with Masteriyo LMS, AWP Classifieds, WP Directory Kit and WP BASE Booking."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT343_MODE", "patched") == "vuln"
OTHER = os.environ.get("LOT343_OTHER") == "1"  # a site without any of these plugins
CATCHALL = os.environ.get("LOT343_CATCHALL") == "1"  # answers every request with the same markers
NOSECRET = os.environ.get("LOT343_NOSECRET") == "1"  # no Stripe signing secret set
NOSTRIPE = os.environ.get("LOT343_NOSTRIPE") == "1"  # Stripe addon off
ACCEPTALL = os.environ.get("LOT343_ACCEPTALL") == "1"  # every ajax action answers success

READMES = {
    "learning-management-system": ("\ufeff=== Masteriyo LMS - Online Course Builder ===", "2.1.5", "2.1.6"),
    "wp-base-booking-of-appointments-services-and-events": (
        "=== WP BASE Booking of Appointments, Services and Events ===", "5.9.0", "6.0.0"),
}
MARKERS = '{"status":"ok","items":[]}'
WDK = '{"message":"No message returned!","pagination":true,"output":[],"errors":"","success":true,"results":[]}'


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

    def _handle(self, form):
        url = urlsplit(self.path)
        m = re.fullmatch(r"/wp-content/plugins/([^/]+)/readme\.txt", url.path)
        if CATCHALL:
            # Fixed releases in the readmes, every probe marker in every other reply
            if m and m[1] in READMES:
                return self._send(200, f"{READMES[m[1]][0]}\nStable tag: {READMES[m[1]][2]}\n", "text/plain")
            return self._send(200, WDK if form else MARKERS, "application/json")
        if m and m[1] in READMES and not OTHER:
            name, old, new = READMES[m[1]]
            return self._send(200, f"{name}\nStable tag: {old if VULN else new}\n", "text/plain")
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(200 if url.path == "/" else 404, "<html><body>Site</body></html>")
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        action = query.get("action") or form.get("action", "")
        if OTHER:
            return self._send(400, "0")
        if ACCEPTALL:
            return self._send(200, '{"success":true,"data":[]}', "application/json")
        if action == "masteriyo_stripe_webhook" and not NOSTRIPE:
            if VULN or NOSECRET:
                return self._send(200, '{"success":true,"data":[]}', "application/json")
            return self._send(400, '{"success":false,"data":{"message":"Stripe-Signature header is missing."}}',
                              "application/json")
        if action == "awpcp-autocomplete-users" and VULN:
            return self._send(200, MARKERS, "application/json")
        if action == "wdk_public_action" and form.get("function") == "select_2_ajax":
            if VULN:
                return self._send(200, WDK, "application/json")
            return self._send(403, "-1")
        return self._send(400, "0")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(data).items()} or ({"_raw": data} if data else {})
        self._handle(form)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
