#!/usr/bin/env python3
"""WordPress plugins of lot 589.

LOT589_PRODUCT: registration (Simple User Registration readme) | alinext (readme and core/info API)
LOT589_MODE:    vuln | patched
LOT589_VARIANT: "" | other (another product) | noapi (API disabled, readme only) | everywhere (every URL prints OPML,
                and the API names itself)
LOT589_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT589_PRODUCT", "alinext")
VULN = os.environ.get("LOT589_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT589_VARIANT", "")
PREFIX = os.environ.get("LOT589_PREFIX", "")
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n\t<head><title>Links for Mock</title></head>\n\t<body></body>\n</opml>\n'


def readme():
    if PRODUCT == "registration":
        name = "Another Plugin" if VARIANT == "other" else (
            "Simple User Registration" if VULN else "MemberHero \u2013 Simple User Registration &amp; Login")
        return "=== %s ===\nStable tag: %s\n" % (name, "6.8" if VULN else "6.9")
    name = "Another Plugin" if VARIANT == "other" else "AliNext \u2013 AliExpress Dropshipping Plugin for WooCommerce"
    versions = ["3.7.6", "3.7.5"] if VULN else ["3.7.7", "3.7.6"]
    log = "".join("= %s - 2026-11-25 =\n* Fix.\n\n" % v for v in versions)
    return "=== %s ===\nStable tag: trunk\n\n== Changelog ==\n\n%s" % (name, log)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        slug = "wp-registration" if PRODUCT == "registration" else "ali2woo-lite"
        api = PRODUCT == "alinext" and VARIANT not in ("noapi", "other") and query.get("a2w-json") == ["core/info"]
        if VARIANT == "everywhere" and "controller" in query:
            return self._send(200, OPML, "text/xml")
        if api and url.path == PREFIX + "/":
            controller = query.get("controller", [""])[0]
            if not controller:
                return self._send(200, json.dumps({"status": "ok", "json_api_version": "1.0.0",
                                                   "controllers": ["core"]}), "application/json")
            if VULN and controller == "../../../wp-links-opml":
                return self._send(200, OPML, "text/xml")
            return self._send(404, json.dumps({"status": "error", "error": "Unknown controller"}), "application/json")
        if url.path == "%s/wp-content/plugins/%s/readme.txt" % (PREFIX, slug):
            return self._send(200, readme())
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
