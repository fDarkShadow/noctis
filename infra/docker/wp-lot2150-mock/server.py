#!/usr/bin/env python3
"""WordPress stand-in for the CVE-2025-13138 / -14068 / -1323 / -13384 tests (lot 2150).

LOT2150_PRODUCT: wdk | nakama | recall | cpcf
LOT2150_MODE:
  vuln      vulnerable plugin
  patched   fixed plugin
  version   old readme, the flaw cannot be reached (version report only)
  backport  old readme, fixed behaviour (clean)
  noreadme  vulnerable behaviour without the plugin readme (clean)
  other     another product answering 200 to everything (clean)
  laggy     fixed plugin on a uniformly slow site (clean)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT2150_PRODUCT", "wdk")
MODE = os.environ.get("LOT2150_MODE", os.environ.get("LOT2150_DEFAULT", "patched"))

PLUGINS = {
    "wdk": ("wpdirectorykit", "README.txt", "WP Directory Kit", "1.4.3", "1.4.4"),
    "nakama": ("wpnakama", "readme.txt", "WPNakama", "0.6.3", "0.6.4"),
    "recall": ("wp-recall", "readme.txt", "WP-Recall - Registration, Profile, Commerce & More", "16.26.10", "16.26.12"),
    "cpcf": ("cp-contact-form-with-paypal", "README.txt", "CP Contact Form with PayPal", "1.3.56", "1.3.57"),
}
SLUG, README, TITLE, OLD, NEW = PLUGINS[PRODUCT]
VULN = MODE in ("vuln", "noreadme")
NONCE = "87705bd633"
HOME = ('<html><head><title>Lab</title></head><body><script>var Rcl = {"ajaxurl":"/wp-admin/admin-ajax.php",'
        '"user_ID":"0","nonce":"%s"};</script></body></html>') % NONCE


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sleep(self, text):
        m = re.search(r"SLEEP\((\d)\)", text)
        if VULN and m:
            time.sleep(int(m.group(1)))

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, HOME)
        if url.path == "/wp-content/plugins/%s/%s" % (SLUG, README):
            if MODE == "noreadme":
                return self._send(404, "Not found")
            version = NEW if MODE in ("patched", "laggy") else OLD
            return self._send(200, "=== %s ===\r\nContributors: x\r\nStable tag: %s\r\n" % (TITLE, version), "text/plain")
        query = parse_qs(url.query)
        rest = url.path == "/wp-json/WPNakama/v1/boards" or query.get("rest_route") == ["/WPNakama/v1/boards"]
        if PRODUCT == "nakama" and rest:
            if MODE == "laggy":
                time.sleep(2)
            order = query.get("order_by", [""])[0]
            if MODE in ("patched", "backport", "laggy") and order != "title":
                return self._send(500, '{"code":403,"message":"Invalid order field passed.","data":null}', "application/json")
            if MODE == "version" and order != "title":
                return self._send(403, "Forbidden")
            self._sleep(order)
            return self._send(200, "[]", "application/json")
        if url.path == "/":
            return self._send(200, HOME)
        return self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            return self._send(200, HOME)
        form = parse_qs(raw)
        if PRODUCT == "cpcf":
            if "cp_contactformpp_ipncheck" not in parse_qs(url.query):
                return self._send(200, HOME)
            if "payer_email[]" in unquote_plus(raw):
                if MODE == "version":
                    return self._send(200, HOME)
                return self._send(500, "<p>There has been a critical error on this website.</p>")
            if MODE in ("patched", "backport", "laggy"):
                if MODE == "laggy":
                    time.sleep(2)
                return self._send(200, "IPN validation failed")
            return self._send(200, HOME)
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "laggy":
            time.sleep(2)
        if PRODUCT == "wdk" and form.get("function") == ["select_2_ajax"]:
            if MODE == "version":
                return self._send(403, "Forbidden")
            self._sleep(form.get("columns_search", [""])[0])
            return self._send(200, '{"success":true,"results":[]}', "application/json")
        if PRODUCT == "recall" and form.get("action") == ["rcl_beat"]:
            if form.get("ajax_nonce") != [NONCE]:
                return self._send(200, '{"error":"Signature verification failed!"}', "application/json")
            beat = form.get("databeat", [""])[0]
            # only the private chat between users 1 and 3 exists
            room = "cHJpdmF0ZToxOjM=" in beat and MODE != "version"
            if not room:
                return self._send(200, '[{"result":false,"success":"x","beat_name":"rcl_chat_beat_core"}]', "application/json")
            self._sleep(beat)
            return self._send(200, '[{"result":{"content":"","success":true},"success":"x",'
                                   '"beat_name":"rcl_chat_beat_core"}]', "application/json")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
