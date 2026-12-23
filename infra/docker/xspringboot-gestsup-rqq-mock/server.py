#!/usr/bin/env python3
"""X-SpringBoot, GestSup and Request a Quote for WooCommerce (LOT475_PRODUCT picks one).

LOT475_VARIANT: "other" (another product), "catchall" (the mobile code reply on every path), "readme" (no changelog.txt).
LOT475_PREFIX: web root.
"""
import json
import os
import random
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT475_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT475_PRODUCT", "xspringboot")
VARIANT = os.environ.get("LOT475_VARIANT", "")
PREFIX = os.environ.get("LOT475_PREFIX", "")


def code_reply(key):
    code = "172839" if VULN else str(random.randint(100000, 999999))
    return json.dumps({"msg": "success", "code": 0, "data": {key: code}}, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "catchall":
            return self._send(200, code_reply("msgCode"), "application/json")
        if not path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        other = VARIANT == "other"
        if PRODUCT == "xspringboot" and path in ("/sys/mobile/code", "/sys/email/code"):
            if other:
                return self._send(200, '{"msg":"success","code":0,"data":{}}', "application/json")
            return self._send(200, code_reply("msgCode" if "mobile" in path else "emailCode"), "application/json")
        if PRODUCT == "gestsup" and path == "/changelog.php":
            title = "Another Release Notes" if other else "GestSup Release Notes"
            version = "3.2.61" if VARIANT == "reissued" else ("3.2.60" if VULN else "3.2.62")
            return self._send(200, "#################################<br />\n# @Name : %s  <br />\n"
                                   "# @Version : %s   \t <br />\n\n# @Name : %s  <br />\n# @Version : 3.2.59 <br />\n"
                                   % (title, version, title), "text/html")
        if PRODUCT == "rfq" and VARIANT != "readme" and path == "/wp-content/plugins/woocommerce-request-a-quote/changelog.txt":
            title = "Another Plugin" if other else "WooCommerce Request a Quote Plugin"
            version = "2.9.2" if VULN else "2.9.3"
            return self._send(200, "*** %s Change log ***\n\n2026-09-26 - version %s\n* Fix\n\n2026-08-01 - version 2.9.1\n" % (title, version))
        if PRODUCT == "rfq" and VARIANT == "readme" and path == "/wp-content/plugins/woocommerce-request-a-quote/readme.txt":
            title = "Another Plugin" if other else "Request a Quote for WooCommerce"
            version = "2.9.2" if VULN else "2.9.3"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
