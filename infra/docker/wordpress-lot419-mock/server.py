#!/usr/bin/env python3
"""WordPress plugins and themes of five 2026 flaws.

LOT_PRODUCT: icarry | arvow | storegrowth | cartify | nokri
LOT_MODE:    vuln | patched
LOT_VARIANT: "" | noexploit (affected version, exploit path closed) | other (another product at the same paths)
             | catchall (every unknown path answers 200 with the same log-like text)
LOT_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import json
import os
import re
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "icarry")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")
PREFIX = os.environ.get("LOT_PREFIX", "")
NONCE = "0a1b2c3d4e"

# product -> (vulnerable version, fixed version)
VERSIONS = {"icarry": ("2.9", "2.10"), "arvow": ("1.5.3", "1.5.4"), "storegrowth": ("2.1.1", "2.1.2"),
            "cartify": ("1.3.0.1", "1.4"), "nokri": ("1.6.6", "1.6.7")}
VERSION = VERSIONS[PRODUCT][0 if VULN else 1]
PLUGINS = {"icarry": ("icarry", "iCARRY"), "arvow": ("journalist-ai", "Arvow AI SEO Writer"),
           "storegrowth": ("storegrowth-sales-booster", "StoreGrowth - Upsell, BOGO & Side Cart for WooCommerce")}
THEMES = {"cartify": ("cartify", "Cartify"), "nokri": ("nokri", "Nokri")}
LOG_DIR = "/wp-content/uploads/icarry-shipping-for-woocommerce/"
LOG_BODY = '\n{"dest":"lab address"}'


def static_files():
    if PRODUCT in PLUGINS:
        slug, name = PLUGINS[PRODUCT]
        if VARIANT == "other":
            name = "Another Plugin"
        text = "=== %s ===\r\nContributors: lab\r\nStable tag: %s \r\n" % (name, VERSION)
        return {"/wp-content/plugins/%s/readme.txt" % slug: text}
    slug, name = THEMES[PRODUCT]
    if VARIANT == "other":
        name = "Twenty Twenty-Four"
    return {"/wp-content/themes/%s/style.css" % slug: "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, VERSION)}


FILES = static_files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")), "application/json")

    def _route(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return None, {}
        return url.path[len(PREFIX):], parse_qs(url.query)

    def do_GET(self):
        path, query = self._route()
        if path in FILES:
            return self._send(200, FILES[path])
        if VARIANT == "catchall":
            return self._send(200, LOG_BODY)
        if path and PRODUCT == "icarry" and VARIANT == "" and VULN and path.startswith(LOG_DIR):
            today = datetime.now(timezone.utc).date().toordinal()
            logged = date.fromordinal(today - 3).isoformat()
            if unquote(path[len(LOG_DIR):]) == "icarry_orderDataToICarryRequest-[%s].log" % logged:
                return self._send(200, LOG_BODY)
        if PRODUCT == "storegrowth" and VARIANT in ("", "other"):
            if path == "/" and VARIANT == "":
                return self._send(200, '<script>var spsgFrontend = {"checkoutUrl":"http:\\/\\/x\\/checkout\\/",'
                                  '"nonce":"%s","isPro":""};</script>' % NONCE, "text/html")
            if path == "/wp-admin/admin-ajax.php" and query.get("action") == ["spsg_fly_cart_frontend"]:
                if query.get("_ajax_nonce") != [NONCE]:
                    return self._send(403, "-1")
                method = query.get("method", [""])[0]
                if VULN and method == "register_hooks":
                    return self._json(200, {"success": True, "data": {"cartCountLocation": "0", "htmlResponse": None}})
                if VULN:
                    return self._send(200, "")
                return self._json(200, {"success": False, "data": {"message": "Method Not Found"}})
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path, query = self._route()
        if PRODUCT != "arvow" or path != "/" or query.get("rest_route") != ["/journalistai/v1/webhook"]:
            return self._send(404, "Not found")
        if VARIANT == "catchall":
            return self._json(200, "Integration successful")
        try:
            secret = json.loads(raw).get("secret")
        except ValueError:
            secret = None
        # "noexploit" is a site of an affected version with a configured secret
        if VULN and VARIANT == "" and secret is False:
            return self._json(200, "Integration successful")
        self._json(401, "Unauthorized")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
