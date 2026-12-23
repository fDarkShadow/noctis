#!/usr/bin/env python3
"""PrestaShop gmfeed module mock (CVE-2026-85520): only the module descriptor.
vuln: 2.3.8; patched: 2.3.9; other: another module's descriptor with an old version."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GMFEED_MODE", "patched")
NAME, VERSION = {"vuln": ("gmfeed", "2.3.8"), "patched": ("gmfeed", "2.3.9"), "other": ("gsitemap", "2.0.0")}[MODE]
CONFIG = """<?xml version="1.0" encoding="UTF-8" ?>
<module>
    <name>%s</name>
    <displayName><![CDATA[Google Merchant Center Feed]]></displayName>
    <version><![CDATA[%s]]></version>
    <author><![CDATA[MyPresta.eu]]></author>
</module>
""" % (NAME, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path == "/modules/gmfeed/config.xml"
        body = (CONFIG if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/xml" if found else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
