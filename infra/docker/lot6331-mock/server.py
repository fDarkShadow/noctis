#!/usr/bin/env python3
# Mock for the lot 6331 tests. LOT6331_PRODUCT picks the product, LOT6331_VARIANT a look-alike case.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6331_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT6331_PRODUCT", "sg")
VARIANT = os.environ.get("LOT6331_VARIANT", "")

SG = "/wp-content/plugins/spiritual-gifts-survey/"
RTB = "/wp-content/plugins/restaurant-reservations/readme.txt"
WMF = "/sites/all/modules/webform_multifile/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if PRODUCT == "sg" and path == SG + "readme.txt":
            if VARIANT == "other":
                return self._send(200, "=== Another Survey ===\nStable tag: 0.9.10\n")
            tag = "0.9.10" if VULN else "0.9.11"
            return self._send(200, "=== Plugin Name ===\nStable tag: %s\n\nSpiritual Gifts Survey to help church members.\n" % tag)
        if PRODUCT == "rtb" and path == RTB:
            name = "Another Booking" if VARIANT == "other" else "Five Star Restaurant Reservations - WordPress Booking Plugin"
            tag = "2.7.6" if VULN else "2.7.7"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, tag))
        if PRODUCT == "cp4d":
            title = "Another Console" if VARIANT == "other" else "IBM Cloud Pak for Data"
            if path in ("/auth/login/zenportal", "/zen/", "/"):
                return self._send(200, "<html><head><title>%s</title></head></html>" % title, "text/html")
            if path == "/error":
                value = parse_qs(url.query).get("error", [""])[0]
                if VARIANT == "json":
                    return self._send(200, '{"error":"%s"}' % value, "application/json")
                if not VULN:
                    value = html.escape(value)
                return self._send(200, "<html><body><p>%s</p></body></html>" % value, "text/html; charset=utf-8")
        if PRODUCT == "wmf" and path == WMF + "webform_multifile.js":
            if VARIANT == "other":
                return self._send(200, "(function ($) {})(jQuery);", "application/javascript")
            return self._send(200, "Drupal.behaviors.webform_multifile = { attach: function () {} };", "application/javascript")
        if PRODUCT == "wmf" and path == WMF + "multifile/jquery.MultiFile.js":
            if not VULN and VARIANT != "escaped":
                return self._send(404, "Not found")
            name = "v.match(/[^\\/\\\\]+$/gi)[0]"
            if VARIANT == "escaped":
                name = "Drupal.checkPlain(" + name + ")"
            line = "MultiFile.STRING.file.replace('$file', " + name + ")+'</span>'"
            return self._send(200, "a = $('<span>'+" + line + ");\n", "application/javascript")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        if PRODUCT == "sg" and url.path == SG + "gifts-email.php":
            if VARIANT == "blocked":
                return self._send(403, "Forbidden", "text/html")
            if form.get("anotherField", [""])[0] != "":
                return self._send(200, "", "text/html")
            score = form.get("topScore_2", [""])[0]
            if not VULN or VARIANT == "escaped":
                score = html.escape(score)
            return self._send(200, "message: <br /><h1>Spiritual Gifts Survey</h1><div>#2 Gift,  (%s)</div>ERROR" % score, "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
