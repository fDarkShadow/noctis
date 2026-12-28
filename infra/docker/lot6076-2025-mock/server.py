#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-23645, -23646, -23647, -23648 and -23650.

PRODUCT: fci, lir, clap, adsmiddle or tidy. MODE: vuln (last affected release) or patched (no plugin has a fixed
release: clap escapes its input and lir announces a hypothetical later release; for the other three, whose checks
read presence, the plugin has been removed). PREFIX: subdirectory WordPress is installed in. OTHER: another product
under the same paths. FOLDER: another plugin folder name (tidy, for a manual install). CATCHALL: every path answers the same page that echoes the query escaped. AJAX (clap):
"blocked" (a firewall answers 403 to the probe) or "inactive" (the site answers its normal page).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "clap")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
CATCHALL = os.environ.get("CATCHALL")
AJAX = os.environ.get("AJAX")

SLUGS = {
    "fci": ("find-content-ids", "readme.txt"),
    "lir": ("library-instruction-recorder", "README.txt"),
    "clap": ("wp-clap", "readme.txt"),
    "adsmiddle": ("adsmiddle", "readme.txt"),
    "tidy": ("tidyro", "readme.txt"),
}


def readme():
    """The lines of the official readme files that the checks read, or those of another plugin (OTHER)."""
    if OTHER:
        return "=== Bookstore ===\nContributors: someone\nTags: books\nStable tag: 1.0\n"
    if PRODUCT == "fci":
        return "=== Find Content IDs ===\nContributors: optimizeworldwide\nStable tag: 4.7\n"
    if PRODUCT == "lir":
        tag = "1.1.4" if VULN else "1.1.5"
        return f"=== Library Instruction Recorder ===\nContributors: mbrooks34\nStable tag: {tag}\n"
    if PRODUCT == "clap":
        tag = "1.5" if VULN else "1.6"
        return f"=== WP-Clap ===\nContributors: Ariagle \nStable tag: {tag}\n"
    if PRODUCT == "adsmiddle":
        return "\ufeff=== AdsMiddle ===\nContributors: wjharil\nStable tag: 2.2.3\n"
    return ("=== Plugin Name ===\nContributors: P.Razvan, O.Cristian, B.Florin\n"
            "Tags: tidy, tidy network, tidy.ro, category hook\nStable tag: 4.3\n")


def clap_button(post_id):
    # WordPress slashes request quotes before the plugin prints them
    shown = post_id.replace('"', '\\"') if VULN else html.escape(post_id)
    return ('<!-- BEGIN WP-Clap --><h3 class="wp_clap_title" >Clap</h3>'
            f'<div id="wp_clap_do_{shown}" class="wp_clap_do"><a href="javascript:void(0);">Clap</a></div>')


HOME = "<!doctype html>\n<html><head><title>Blog</title></head><body>Home</body></html>"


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
        query = parse_qs(url.query)
        slug, name = SLUGS[PRODUCT]
        slug = os.environ.get("FOLDER", slug)
        removed = not VULN and not OTHER and PRODUCT in ("fci", "adsmiddle", "tidy")
        if CATCHALL:
            self._send(200, f"<!DOCTYPE html><html><body>{html.escape(url.query)}</body></html>")
        elif url.path == f"{PREFIX}/wp-content/plugins/{slug}/{name}" and not removed:
            self._send(200, readme(), "text/plain")
        elif url.path == f"{PREFIX}/index.php":
            if PRODUCT != "clap" or OTHER or AJAX == "inactive" or query.get("action") != ["clp_ajax"]:
                self._send(200, HOME)
            elif AJAX == "blocked":
                self._send(403, "Forbidden", "text/plain")
            else:
                self._send(200, clap_button(query.get("post_id", [""])[0]))
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
