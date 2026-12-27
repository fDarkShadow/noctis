#!/usr/bin/env python3
"""WooCommerce Product Table Lite mock (CVE-2024-10899, CVE-2024-13472).

Serves the plugin readme and the public wcpt_ajax action, filtering the table attributes the way each release does:
<= 3.8.6 not at all, 3.8.7 keeps only harmless characters, 3.8.8 to 3.9.4 drop "[] " and "< " only, >= 3.9.5 drops
every bracket and angle bracket. WCPT_VERSION overrides the release of the mode. WCPT_AJAX=blocked answers 403 (a WAF),
WCPT_AJAX=nowc renders nothing for the shortcode
(WooCommerce inactive), WCPT_README=hidden hides the readme, WCPT_AJAX=echo echoes the decoded query on a page that is not the plugin's.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WCPT_MODE", "patched") == "vuln"
VERSION = os.environ.get("WCPT_VERSION") or ("3.8.6" if VULN else "3.9.5")
AJAX = os.environ.get("WCPT_AJAX", "")
HIDDEN = os.environ.get("WCPT_README", "") == "hidden"
README = ("=== WooCommerce Product Table Lite ===\nContributors: wcproducttable\nStable tag: trunk\n"
          "\n== Changelog ==\n\n= " + VERSION + " =\nFixed\n* Maintenance release.\n\n= 1.0.0 =\n* Initial release.\n")


def sanitize(attrs):
    v = tuple(int(x) for x in VERSION.split("."))
    if v <= (3, 8, 6):
        return attrs
    if v == (3, 8, 7):
        return re.sub(r"""[^a-zA-Z0-9\s=\-_"']""", "", attrs)
    if v <= (3, 9, 4):
        return re.sub(r"\[\]\s|<\s", "", attrs)
    return re.sub(r"[\[\]<>]", "", attrs)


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
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/wp-content/plugins/wc-product-table-lite/readme.txt" and not HIDDEN:
            return self._send(200, README, "text/plain")
        if url.path != "/wp-admin/admin-ajax.php" or query.get("action") != "wcpt_ajax" or not query.get("id"):
            return self._send(400 if url.path == "/wp-admin/admin-ajax.php" else 404, "0")
        if AJAX == "blocked":
            return self._send(403, "Forbidden")
        raw = query.get(query["id"] + "_sc_attrs", "")
        if AJAX == "echo":
            return self._send(200, "<html><body>You asked for " + " ".join(query.values()) + "</body></html>")
        attrs = ""
        try:
            for key, val in json.loads(raw).items():
                if key in ("category", "class", "limit"):
                    attrs += ' %s ="%s" ' % (key, val)
        except (ValueError, AttributeError):
            pass
        text = '[product_table id="%d" %s ]' % (int(query["id"]), sanitize(attrs))
        if AJAX == "nowc":
            return self._send(200, text.split("]", 1)[1])
        # WordPress ends the shortcode at the first closing bracket; the rest stays as it is.
        self._send(200, '<div class="wcpt-notice">No product table settings were found for this id.</div>'
                   + text.split("]", 1)[1])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
