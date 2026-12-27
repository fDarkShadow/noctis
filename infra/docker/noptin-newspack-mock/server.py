#!/usr/bin/env python3
"""Mock of a WordPress site with one of: Noptin, CRM Perks Forms, Newsmatic, Newspack Newsletters, Tablesome.

NN_PRODUCT: noptin | crm | newsmatic | newspack | tablesome | tablesome-premium
NN_VARIANT: "" | other (another product answers) | mailchimp (Newspack without content route)
NN_PREFIX:  sub-directory WordPress is installed in
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("NN_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("NN_PRODUCT", "noptin")
VARIANT = os.environ.get("NN_VARIANT", "")
PREFIX = os.environ.get("NN_PREFIX", "")

# product -> (path under wp-content, plugin or theme name, last affected, first fixed)
PRODUCTS = {
    "noptin": ("plugins/newsletter-optin-box/readme.txt", "Simple Newsletter Plugin - Noptin", "3.4.2", "3.4.3"),
    "crm": ("plugins/crm-perks-forms/readme.txt", "CRM Perks Forms - Wordpress Form Builder", "1.1.5", "1.1.6"),
    "tablesome": ("plugins/tablesome/readme.txt", "Tablesome - Responsive Table", "1.0.33", "1.0.34"),
    "tablesome-premium": ("plugins/tablesome-premium/readme.txt", "Tablesome - Responsive Table", "1.0.33", "1.0.34"),
    "newsmatic": ("themes/newsmatic/style.css", "Newsmatic", "1.3.1", "1.3.3"),
    "newspack": ("plugins/newspack-newsletters/CHANGELOG.md", "newspack-newsletters", "2.13.2", "2.13.3"),
}


def static_file():
    path, name, old, new = PRODUCTS[PRODUCT]
    version = old if VULN else new
    if VARIANT == "other":
        name, version = "Another Product", "1.0.0"
    if PRODUCT == "newsmatic":
        return path, "/*!\nTheme Name: %s\nVersion: %s\n*/\n" % (name, version)
    if PRODUCT == "newspack":
        repo = "Automattic/newspack-newsletters" if VARIANT != "other" else "example/another-plugin"
        return path, "## [%s](https://github.com/%s/compare/v2.13.1...v%s) (2024-04-17)\n" % (version, repo, version)
    return path, "=== %s ===\nStable tag: %s\n" % (name, version)


def route_index(provider):
    ns = "newspack-newsletters/v1/" + provider
    arg = "id" if VULN else "public_id"
    routes = {"/" + ns: {}, "/%s/(?P<id>[\\a-z]+)/retrieve" % ns: {}}
    # fixed releases drop the ActiveCampaign content route
    if VULN or provider == "campaign_monitor":
        routes["/%s/(?P<%s>[\\a-z]+)/content" % (ns, arg)] = {}
    return json.dumps({"namespace": ns, "routes": routes})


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
        url = urlsplit(self.path)
        rest = parse_qs(url.query).get("rest_route", [""])[0]
        if PRODUCT == "newspack" and unquote(url.path) == PREFIX + "/" and VARIANT == "":
            provider = rest.rsplit("/", 1)[-1]
            if rest.startswith("/newspack-newsletters/v1/") and provider in ("campaign_monitor", "active_campaign"):
                return self._send(200, route_index(provider), "application/json")
        path, body = static_file()
        if unquote(url.path) == "%s/wp-content/%s" % (PREFIX, path):
            return self._send(200, body)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
