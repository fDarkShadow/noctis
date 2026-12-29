#!/usr/bin/env python3
"""Global Gallery, Wikipedia Preview, Directus, Altair and Coupon Affiliates, chosen by PRODUCT."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
# globalgallery: readme (default) | assets | libs; wikipedia: rest (default) | blocked | noroute | allowall; directus: spec | old
SOURCE = os.environ.get("SOURCE", "")
VERSIONS = {"globalgallery": ("9.2.3", "9.2.4"), "altair": ("5.2.2", "5.2.3"), "coupon": ("6.4.0", "6.4.2"),
            "wikipedia": ("1.15.0", "1.16.0"), "directus": ("11.8.0", "85518d15b1f6437104605657fa0ce019561257d7")}
VERSION = os.environ.get("VERSION") or VERSIONS.get(PRODUCT, ("1.0", "2.0"))[0 if VULN else 1]
ROUTE = "wikipediapreview/v1"


def readme(name):
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release\n" % (
        "Simple Newsletter" if OTHER else name, VERSION, VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        if PRODUCT != "wikipedia":
            return self._send(404, "Not found")
        if SOURCE == "blocked":
            return self._send(401, '{"code":"rest_not_logged_in"}', "application/json")
        if SOURCE == "noroute":
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
        for name in ("reset", "count"):
            if self.path in (f"{PREFIX}/wp-json/{ROUTE}/{name}/", f"{PREFIX}/?rest_route=/{ROUTE}/{name}/"):
                allow = SOURCE == "allowall" or (name == "reset" and VULN)
                ns = "other\\/v1" if OTHER else "wikipediapreview\\/v1"
                body = '{"namespace":"%s","methods":["POST"],"endpoints":[{"methods":["POST"],"args":[]}]}' % ns
                return self._send(200, body, "application/json", [("Allow", "POST")] if allow else ())
        self._send(404, "Not found")

    def do_GET(self):
        path = self.path
        if not path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if PRODUCT == "globalgallery":
            if SOURCE in ("", "both") and path == "/wp-content/plugins/global-gallery/readme.txt":
                return self._send(200, readme("Global Gallery - Wordpress Responsive Gallery"))
            if SOURCE in ("assets", "libs") and path == "/":
                name = "css/frontend.min.css" if SOURCE == "assets" else "js/lightbox/lc-lightbox.min.js"
                title = "other-gallery" if OTHER else "global-gallery"
                return self._send(200, "<html><head><link href='/wp-content/plugins/%s/%s?ver=%s'></head></html>"
                                  % (title, name, VERSION), "text/html")
        if PRODUCT == "altair" and path == "/wp-content/themes/altair/style.css":
            name = "Altairlogy Magazine" if OTHER else "Altair"
            return self._send(200, "/*\nTheme Name: %s\nVersion: %s\n*/\n" % (name, VERSION), "text/css")
        if PRODUCT == "coupon" and path == "/wp-content/plugins/woo-coupon-usage/readme.txt":
            return self._send(200, readme("Coupon Affiliates - Affiliate Plugin for WooCommerce"))
        if PRODUCT == "wikipedia" and path == "/wp-content/plugins/wikipedia-preview/readme.txt":
            return self._send(200, readme("Wikipedia Preview"))
        if PRODUCT == "directus":
            return self.directus(path)
        self._send(404, "Not found")

    def directus(self, path):
        title = "Some Other API" if OTHER else "Dynamic API Specification"
        if path == "/server/specs/oas":
            if SOURCE == "old":
                return self._send(403, '{"errors":[{"message":"You don\'t have permission to access this."}]}',
                                  "application/json")
            spec = {"openapi": "3.0.1", "info": {"title": title, "description": "Generated specification.",
                                                 "version": VERSION}, "paths": {}}
            return self._send(200, json.dumps(spec, separators=(",", ":")), "application/json")
        if SOURCE == "old" and path == "/admin/":
            return self._send(200, '<html><head><script type="module" src="./assets/index.30e68daf.entry.js"></script>'
                              '</head><body><noscript>%s doesn\'t work without JavaScript</noscript></body></html>'
                              % ("this app" if OTHER else "Directus"), "text/html")
        if SOURCE == "old" and path == "/admin/assets/index.30e68daf.entry.js":
            return self._send(200, 'const ea="%s",ht=Ct({id:"appStore",state:()=>({})})' % VERSION,
                              "application/javascript")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
