#!/usr/bin/env python3
"""Stand-in for the four targets of lot 5162, chosen by LOT_PRODUCT.

LOT_MODE: "" (the product), "other" (another product at the same paths), "catchall" (every path gets the same
success reply), "echo" (the query is echoed back), "blocked" (ajax answers 403), "array" (openhab: the hidden
configuration path answers a JSON array).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_VARIANT", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "openhab")
MODE = os.environ.get("LOT_MODE", "")


def readme(title, version):
    return ("=== %s ===\nContributors: x\nStable tag: trunk\n\n== Changelog ==\n\n= %s =\nbit.ly fixes.\n"
            "\n= 1.0.0 =\nFirst.\n" % (title, version))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "catchall":
            return self._send(200, '{"ok":true}', "application/json")
        if MODE == "echo":
            return self._send(200, "<p>" + parse_qs(url.query).get("id", [path])[0] + "</p>", "text/html")
        other = MODE == "other"
        if PRODUCT == "openhab":
            if path == "/rest/":
                if other:
                    return self._send(200, '{"version":"1","links":[]}', "application/json")
                return self._send(200, '{"version":"8","runtimeInfo":{"version":"%s"},"links":[]}'
                                  % ("4.2.0" if VULN else "4.2.1"), "application/json")
            if path == "/rest/cv/config/hidden":
                if MODE == "array":
                    return self._send(200, "[]", "application/json")
                if VULN or other:
                    return self._send(200, '{"influx":{"password":"noctis-mock-secret"}}', "application/json")
                return self._send(401, '{"error":{"message":"Authentication required","http-code":401}}',
                                  "application/json")
        elif PRODUCT == "wcpt":
            title = "Other Plugin" if other else "WooCommerce Product Table Lite"
            if path == "/wp-content/plugins/wc-product-table-lite/readme.txt":
                return self._send(200, readme(title, "3.5.1" if VULN else "3.8.6"))
            query = parse_qs(url.query)
            if path == "/wp-admin/admin-ajax.php" and query.get("action") == ["wcpt_ajax"] and not other:
                if MODE == "blocked":
                    return self._send(403, "Forbidden")
                shortcode = query.get("id", [""])[0]
                m = re.search(r"caption=(\w+)\]x\[/caption\]", shortcode)
                if VULN and m:
                    return self._send(200, '<figure class="wp-caption alignnone">x<figcaption class="wp-caption-text">'
                                      + m.group(1) + "</figcaption></figure>", "text/html")
                return self._send(200, "", "text/html")
        elif PRODUCT == "bitly":
            if path == "/wp-content/plugins/wp-bitly/README.txt":
                title = "Another Shortener" if other else "Bitly's Wordpress Plugin"
                version = "2.7.2" if VULN else "2.7.3"
                return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n\nUses bit.ly.\n"
                                  % (title, version))
        elif PRODUCT == "hello-agency":
            if path == "/wp-content/themes/hello-agency/style.css":
                name = "Hello Agency Child" if other else "Hello Agency"
                return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n"
                                  % (name, "1.0.5" if VULN else "1.0.6"), "text/css")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
