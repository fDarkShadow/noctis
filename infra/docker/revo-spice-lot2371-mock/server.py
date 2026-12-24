#!/usr/bin/env python3
"""WordPress products of the CVE-2025-39461..39568 lot.

LOT_PRODUCT: docket | smartagreements | revo | spiceblocks | storecontrl
LOT_MODE:    vuln | patched
LOT_VARIANT: "" | other (same path, another product) | guarded (vulnerable
             storecontrl version, download blocked) | catchall (every POST
             answers with a passwd file)
LOT_PREFIX:  WordPress sub-directory, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "docket")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")
PREFIX = os.environ.get("LOT_PREFIX", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"

# product -> (vulnerable version, later version, announced name, directory)
PRODUCTS = {
    "docket": ("24.07.02", "24.07.03", "Docket Cache - Object Cache Accelerator", "docket-cache"),
    "smartagreements": ("1.0.3", "1.0.4", "Smart Agreements", "smart-agreements"),
    "revo": ("4.0.26", "4.0.27", "SW Revo", "sw_revo"),
    "spiceblocks": ("2.0.7.7", "2.0.7.8", "Spice Blocks", "spice-blocks"),
    "storecontrl": ("4.1.3", "4.1.4", "StoreContrl Woocommerce", "storecontrl-wp-connection"),
}
VULN_V, FIXED_V, NAME, SLUG = PRODUCTS[PRODUCT]
VERSION = VULN_V if VULN else FIXED_V
if VARIANT == "other":
    NAME = "Twenty Twenty-Four"

if PRODUCT == "revo":
    PATH = "/wp-content/themes/%s/style.css" % SLUG
    BODY = "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (NAME, VERSION)
else:
    PATH = "/wp-content/plugins/%s/readme.txt" % SLUG
    BODY = "=== %s ===\nStable tag: %s\n" % (NAME, VERSION)
if PRODUCT == "spiceblocks":
    # the shipped readme pads the key with tabs and uses CRLF
    BODY = "=== %s ===\r\n\r\nStable tag \t\t\t:\t%s\r\n" % (NAME, VERSION)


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
        if self.path == PREFIX + PATH:
            self._send(200, BODY)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        value = parse_qs(data).get("btnDownloadLog", [""])[0]
        if VARIANT == "catchall":
            self._send(200, PASSWD, "application/octet-stream")
        elif PRODUCT == "storecontrl" and VULN and not VARIANT and value and self.path == PREFIX + "/":
            # readfile() of a missing file sends an empty body with status 200
            found = value.startswith("../") and value.endswith("/etc/passwd")
            self._send(200, PASSWD if found else "", "application/octet-stream")
        else:
            self._send(200, "<html><title>Home</title></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
