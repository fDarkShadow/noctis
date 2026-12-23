#!/usr/bin/env python3
"""Mock for CVE-2026-86591 (Botiga Pro), 85751 (Mailu), 65980 (Chartbrew), 13355 (Meta Box AIO) and 92969 (HUSKY).

LOT468_PRODUCT picks the product, LOT468_MODE vuln|patched, LOT468_VARIANT another behaviour.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT468_PRODUCT", "")
VULN = os.environ.get("LOT468_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT468_VARIANT", "")

README = "=== %s ===\nContributors: x\nStable tag: %s\n\n== Changelog ==\n"
READMES = {
    "botiga": ("/wp-content/plugins/botiga-pro/readme.txt", "Botiga Pro", "1.6.4", "1.6.5"),
    "metabox": ("/wp-content/plugins/meta-box-aio/readme.txt", "Meta Box AIO", "3.11.0", "3.12.0"),
    "husky": ("/wp-content/plugins/woocommerce-products-filter/readme.txt",
              "HUSKY - Products Filter for WooCommerce Professional", "1.4.2", "1.4.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _mailu(self, path):
        if path != "/sso/login" or not self.headers.get("X-Auth-Email"):
            return self._send(200, "<title>Mailu-Admin | Mailu</title>")
        peer = self.client_address[0]
        # VARIANT "create" mimics PROXY_AUTH_CREATE, "whitelisted" a scanner that is itself trusted.
        if VULN:
            proxy = self.headers.get("X-Forwarded-By", peer)
        else:
            proxy = peer
        trusted = [] if VARIANT == "noproxy" else ["172.17.0.1"]
        if VARIANT == "whitelisted":
            trusted.append(peer)
        if proxy not in trusted:
            text = "%s is not on PROXY_AUTH_WHITELIST" % proxy
        elif VARIANT == "create":
            text = "You don&#39;t exist. Go away! (domain=%s)" % self.headers["X-Auth-Email"].rsplit("@", 1)[-1]
        else:
            text = "You don&#39;t exist. Go away! (%s)" % self.headers["X-Auth-Email"]
        self._send(500, "<title>500 Internal Server Error</title>\n<p>%s</p>\n" % text)

    def _chartbrew(self, path, query):
        if path == "/":
            return self._send(200, "Welcome to the API" if VARIANT == "other" else "Welcome to chartBrew server API")
        if path.startswith("/project/dashboard/"):
            headers = [("X-RateLimit-Limit", "5")] if not VULN and "pass=" in query else []
            return self._send(404, "{}", "application/json; charset=utf-8", headers)
        self._send(404, "Not found")

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT == "mailu":
            return self._mailu(url.path)
        if PRODUCT == "chartbrew":
            return self._chartbrew(url.path, url.query)
        if PRODUCT in READMES:
            path, name, old, new = READMES[PRODUCT]
            if VARIANT == "other":
                name = "Another Plugin"
            if PRODUCT == "botiga" and VARIANT in ("assets", "libraries"):
                if url.path != "/":
                    return self._send(404, "Not found")
                version = old if VULN else new
                asset = "assets/js/botiga-pro.min.js" if VARIANT == "assets" else "assets/vendor/swiper/swiper.min.js"
                return self._send(200, '<meta name="generator" content="WordPress 6.8"><script src="/wp-content/'
                                  'plugins/botiga-pro/%s?ver=%s"></script>' % (asset, version))
            if url.path == path:
                return self._send(200, README % (name, old if VULN else new), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
