#!/usr/bin/env python3
"""WordPress mock of Pollin, Newsletters, TotalContest Lite and Accept Donations with PayPal & Stripe.

PRODUCT picks the plugin. MOCK_MODE: vuln, patched, absent (WordPress without the plugin) or echo (a
catch-all page that repeats the request).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

TC = ('"use strict";\nvar TotalContest;\n$el.attr("totalcontest-ajax-url"); addMethod(\'maxfilesize\');\n'
      'var $contest = jQuery(%s).hide();\n')
FILES = {
    "pollin": ("/wp-content/plugins/pollin/readme.txt",
               "=== Pollin ===\nStable tag: 1.01.1\n",
               "=== Pollin ===\nStable tag: 1.01.2\n"),
    "newsletters": ("/wp-content/plugins/newsletters-lite/readme.txt",
                    "=== Newsletters ===\nStable tag: 4.9.9.7\n",
                    "=== Newsletters ===\nStable tag: 4.9.9.8\n"),
    "totalcontest": ("/wp-content/plugins/totalcontest-lite/assets/dist/scripts/frontend.js",
                     TC % "response",
                     "textAreaElement.innerHTML = response;\n" + TC % "decodedHtml"),
}

MODE = os.environ.get("MOCK_MODE") or os.environ.get("WP_MODE", "patched")
PRODUCT = os.environ.get("PRODUCT", "pollin")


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % html.escape(self.path, quote=False))
        elif PRODUCT in FILES and MODE != "absent" and url.path == FILES[PRODUCT][0]:
            self._send(200, FILES[PRODUCT][2 if MODE == "patched" else 1], "text/plain")
        elif (PRODUCT == "donations" and MODE != "absent" and url.path == "/"
              and "wpedon-stripe-checkout-redirect" in query):
            rf = query.get("rf", [""])[0]
            if MODE == "patched" and rf.lower().startswith("javascript:"):
                rf = ""
            self._send(200, "<script>\n          let rf = '%s';\n          rf += 'wpedon_stripe_success=0';\n</script>" % rf)
        elif url.path == "/":
            self._send(200, "<html><body>Blog</body></html>")
        else:
            self._send(404, "<html><body>Page not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
