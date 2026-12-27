#!/usr/bin/env python3
"""WordPress mock for the CVE 2024 SQL injection tests of lot 4158.

WP_PRODUCT: rating, emailverify, sessions, quote, rsvp.
WP_MODE: vuln (affected release, injection works), patched (newer release, input escaped),
blocked (affected readme, injection not observable), other (plugin absent), echo (quotes every request).
WP_PREFIX: optional sub-directory, e.g. /blog.
"""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "rating")
MODE = os.environ.get("WP_MODE", "patched")
PREFIX = os.environ.get("WP_PREFIX", "")
NONCE = "0a1b2c3d4e"

# slug, readme name, header, affected release, fixed release
PRODUCTS = {
    "rating": ("ajax-rating-with-custom-login", "readme.txt", "Ajax Rating with Custom Login", "4.5", "5.0"),
    "emailverify": ("emails-verification-for-woocommerce", "readme.txt",
                    "Customer Email Verification for WooCommerce", "2.8.10", "3.0.0"),
    "sessions": ("activitytime", "README.txt", "WP Sessions Time Monitoring Full Automatic", "1.0.9", "1.1.0"),
    "quote": ("woo-quote-calculator-order", "readme.txt", "Woocommerce Quote Calculator", "1.1", "1.2"),
    "rsvp": ("rsvp-me", "readme.txt", "RSVP ME", "1.9.9", "2.0.0"),
}


def sleep_for(sql):
    m = re.search(r"SLEEP\((\d+)\)", sql)
    if m:
        # the quote calculator runs the injected identifier in two queries
        time.sleep(int(m.group(1)) * (2 if PRODUCT == "quote" else 1))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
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
        if MODE == "echo":
            return self._send(200, "<pre>%s</pre>" % unquote(self.path))
        if MODE == "other" or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        slug, readme, header, old, new = PRODUCTS[PRODUCT]
        if path == "/wp-content/plugins/%s/%s" % (slug, readme):
            version = new if MODE == "patched" else old
            return self._send(200, "=== %s ===\r\nContributors: x\r\nStable tag: %s\r\n" % (header, version),
                              "text/plain")
        if PRODUCT == "emailverify" and path == "/checkout/":
            code = query.get("alg_wc_ev_verify_email", [""])[0]
            if MODE == "vuln" and code:
                sleep_for(json.loads(base64.urlsafe_b64decode(code + "=" * (-len(code) % 4)))["id"])
            return self._send(302, "", headers={"Location": PREFIX + "/cart/"})
        if PRODUCT == "quote" and query.get("rest_route") == ["/wp/v2/pages"] and MODE != "blocked":
            rendered = ("<script>data: {'action':'WooQco_ajax_request_frontend',\n\t\t'security' : '%s',"
                        " 'data' : data}</script>" % NONCE)
            return self._send(200, json.dumps([{"content": {"rendered": rendered}}]), "application/json")
        return self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if MODE == "echo":
            return self._send(200, "<pre>%s</pre>" % unquote(raw))
        if MODE == "other" or urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        action = form.get("action", "")
        vuln = MODE == "vuln"
        if PRODUCT == "rating" and action == "mith_arcl_ajax_rating_query":
            if vuln and form.get("dpost_id", "").endswith("WHERE 1=1"):
                return self._send(200, "<p class='bg-info msg'>Already rated</p>0")
            return self._send(200, "<p class='bg-danger msg'>Please rate the post</p>0")
        if PRODUCT == "sessions" and action == "activitytime_action":
            uri = unquote(form.get("uri", "")[2:-2])
            if vuln:
                sleep_for(uri)
            else:
                uri = uri.replace("'", "").replace("SLEEP(", "")
            return self._send(200, "1 - Query: UPDATE wp_actt_visited_pages SET time_end=now WHERE "
                                   "request_uri = '%s'" % uri)
        if PRODUCT == "quote" and action == "WooQco_ajax_request_frontend":
            if form.get("security") != NONCE:
                return self._send(403, "-1")
            if vuln:
                sleep_for(form.get("quoteID", ""))
            return self._send(200, '<div id="WooQcoProducts"><table></table></div>')
        if PRODUCT == "rsvp" and action == "rsvp_me_event_data":
            m = re.search(r"CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\)", form.get("id", ""))
            title = "Party"
            if vuln and m:
                title = "%s%d" % (bytes.fromhex(m.group(1)).decode(), int(m.group(2)) * int(m.group(3)))
            elif not vuln:
                return self._send(200, '{"error":"Empty result"}0')
            return self._send(200, json.dumps({"id": "1", "title": title}, separators=(",", ":")) + "0")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
