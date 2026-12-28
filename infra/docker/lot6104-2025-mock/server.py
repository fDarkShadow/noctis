#!/usr/bin/env python3
"""WordPress extensions of CVE-2025-23960, -23964, -23966, -23973 and -23979.

PRODUCT: saveimport, googleplus, pasargad, specfit or flashy. MODE: vuln (affected release) or patched (specfit:
10.0.22; saveimport: a hypothetical 0.8, no fixed release exists; the three others escape the reflected value).
PREFIX: subdirectory WordPress is installed in. OTHER: another product under the same paths. CATCHALL: every path
answers a page echoing the decoded query raw. PROBE: "blocked" (a firewall answers 403 to the probe) or "inactive"
(flashy installed but another theme draws the pages). RELEASE: "old" (pasargad 2.5.1 markup, specfit 3.0.9 README).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "flashy")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
CATCHALL = os.environ.get("CATCHALL")
PROBE = os.environ.get("PROBE")
OLD = os.environ.get("RELEASE") == "old"

PLUGINS = "/wp-content/plugins"
SIMPLE = f"{PLUGINS}/google-plus-google/includes/google-api-php-client/examples/plus/simple.php"
VERSION_FILES = {
    "saveimport": f"{PLUGINS}/save-import-image-from-url/readme.txt",
    "googleplus": f"{PLUGINS}/google-plus-google/readme.txt",
    "pasargad": f"{PLUGINS}/a-gateway-for-pasargad-bank-on-woocommerce/readme.txt",
    "specfit": f"{PLUGINS}/try-on-for-woocommerce/README.md",
    "flashy": "/wp-content/themes/flashy/style.css",
}


def version_file():
    """The lines of the official files that the checks read, or those of another product (OTHER)."""
    if OTHER:
        if PRODUCT == "flashy":
            return "/*\n Theme Name: Bookstore\n Version: 1.0\n*/\n"
        return "=== Bookstore ===\nContributors: someone\nStable tag: 0.1\n\n== Changelog ==\n\n0.1: First\n"
    if PRODUCT == "saveimport":
        newer = "" if VULN else "0.8: Escape the form values\n\n"
        return ("=== Save & Import Image from URL ===\nContributors: basteln3rk\nStable tag: trunk\n\n"
                f"== Changelog ==\n\n{newer}0.7: Minor enhancements\n\n* Add note how to find uploader\n\n"
                "0.5: First public release\n")
    if PRODUCT == "googleplus":
        return "=== Google Plus ===\nContributors: Ajitae\nStable tag: 1.0.3\n"
    if PRODUCT == "pasargad":
        tag = "2.5.1" if OLD else "2.5.2"
        return f"=== a Gateway for Pasargad Bank on WooCommerce ===\nContributors: AlaFalaki\nStable tag: {tag}\n"
    if PRODUCT == "specfit":
        if OLD:
            return "# SpecFit-Virtual Try On Woocommerce\nContributors: dugudlabs\nStable tag: 3.0.9\n"
        tag = "10.0.21" if VULN else "10.0.22"
        return ("\ufeff=== SpecFit | Try & Shop \u2013 AI Virtual Try-On for WooCommerce ===\n"
                f"Contributors: dugudlabs\nStable tag: {tag}\n")
    return ("/*\n Theme Name: flashy\n Theme URI: http: //pigsky.net/flashy\n Version: 1.3\n"
            " Author: addo\n */\n")


def reflected(value):
    return value if VULN else html.escape(value)


def page(body, theme="twentytwenty"):
    return ("<!DOCTYPE html>\n<html><head><title>Blog</title>"
            f'<link rel="stylesheet" href="/wp-content/themes/{theme}/style.css"></head><body>{body}</body></html>')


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
        if CATCHALL:
            self._send(200, page(unquote_plus(url.query)))
        elif url.path == PREFIX + VERSION_FILES[PRODUCT]:
            self._send(200, version_file(), "text/plain")
        elif PRODUCT == "googleplus" and url.path == PREFIX + SIMPLE and not OTHER and "code" in query:
            if PROBE == "blocked":
                self._send(403, "Forbidden", "text/plain")
            else:
                self._send(200, "The session state () didn't match the state parameter "
                                f"({reflected(query.get('state', ''))})")
        elif url.path == f"{PREFIX}/":
            self.home(query)
        else:
            self._send(404, "Not found", "text/plain")

    def home(self, query):
        probed = "s" in query or "pasargad_bwg_message" in query
        if probed and PROBE == "blocked":
            self._send(403, "Forbidden", "text/plain")
        elif PRODUCT == "flashy" and "s" in query and PROBE != "inactive":
            # OTHER: a theme of its own that also prints the term raw
            theme = "bookstore" if OTHER else "flashy"
            term = query["s"] if OTHER else reflected(query["s"])
            self._send(200, page(f"<h1>\n\tSearch Results for &#8216;{term}&#8216;\n</h1>", theme))
        elif PRODUCT == "pasargad" and "pasargad_bwg_message" in query and not OTHER:
            css = html.escape(query.get("pasargad_bwg_class", ""))
            tail = "" if OLD else "<br />\u0634\u0645\u0627\u0631\u0647: 0"
            self._send(200, page(f'<div class="{css}">{reflected(query["pasargad_bwg_message"])}{tail}</div>'
                                 "<p>Home</p>"))
        else:
            self._send(200, page("Home"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
