#!/usr/bin/env python3
"""WordPress with Crowdfunding for WooCommerce (CVE-2025-32628).

WPC_MODE vuln|patched (patched escapes the form action; its readme announces 3.1.13).
WPC_PREFIX: subdirectory. WPC_VARIANT: "front" (the form is on the home page, the REST API lists no page),
"noform" (no page shows the form, readme only) or "other" (unrelated site that echoes its query).
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WPC_MODE", "patched") == "vuln"
PREFIX = os.environ.get("WPC_PREFIX", "")
VARIANT = os.environ.get("WPC_VARIANT", "")


def form(path, query):
    # WordPress rebuilds the query: names stay as sent (percent-decoded), values are encoded again
    pairs = "&#038;".join("%s=%s" % (k, v) if k != "page_id" else "page_id=" + v
                          for k, v in parse_qsl(query, keep_blank_values=True))
    action = path + ("?" + pairs if pairs else "")
    if not VULN:
        action = html.escape(action.replace("<", "").replace(">", "").replace('"', ""), quote=False)
    return ('<h3>Add New Product</h3><form method="post" action="%s" enctype="multipart/form-data">'
            '<input required type="text" id="alg_wc_crowdfunding_add_new_product_title" '
            'name="alg_wc_crowdfunding_add_new_product_title" value=""></form>' % action)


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
        url = urlsplit(self.path)
        params = dict(parse_qsl(url.query, keep_blank_values=True))
        page = (url.path == PREFIX + "/" and params.get("page_id") == "10") or (
            VARIANT == "front" and url.path == PREFIX + "/" and "rest_route" not in params)
        if VARIANT == "other":
            self._send(200, "<html><body>You asked for: %s</body></html>" % unquote(url.query))
        elif url.path == PREFIX + "/" and params.get("rest_route") == "/wp/v2/pages":
            pages = [] if VARIANT in ("noform", "front") else [{"link": "http://wp.example" + PREFIX + "/?page_id=10"}]
            self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        elif page and VARIANT != "noform":
            self._send(200, form(url.path, url.query))
        elif url.path == PREFIX + "/wp-content/plugins/crowdfunding-for-woocommerce/readme.txt":
            version = "3.1.12" if VULN else "3.1.13"
            self._send(200, "=== Crowdfunding for WooCommerce ===\nStable tag: %s\n" % version, "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
