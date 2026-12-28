#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-23496, -23498, -23500, -23503 and -23505.

PRODUCT: wpfpo, translationpro, scck, captcha or pitlogin. MODE: vuln (last affected release) or patched (no plugin
has a fixed release, so a hypothetical later one that escapes its input). PREFIX: subdirectory WordPress is installed
in. OTHER: another product under the same paths. CATCHALL: every path answers the same page that echoes the query
escaped. AJAX (captcha): "blocked" (a firewall answers 403 to the form request) or "inactive" (admin-ajax answers "0"). FIRST (captcha): release 0.1, whose readme has an empty "Stable tag:".
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "wpfpo")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
CATCHALL = os.environ.get("CATCHALL")
AJAX = os.environ.get("AJAX")
FIRST = os.environ.get("FIRST")

SLUGS = {
    "wpfpo": ("wp-fpo", "readme.txt"),
    "translationpro": ("translation-pro", "README.txt"),
    "scck": ("simple-content-construction-kit", "README.txt"),
    "captcha": ("customizable-captcha-and-contact-us-form", "readme.txt"),
    "pitlogin": ("pit-login-welcome", "Readme.txt"),
}


def readme():
    """The lines of the official readme files that the checks read."""
    if PRODUCT == "wpfpo":
        tag = "1" if VULN else "1.1"
        who = "someone" if OTHER else "husani"
        return f"=== Plugin Name ===\nContributors: {who}\nTags: fpo, for placement only, lorem ipsum\nStable tag: {tag}\n"
    if PRODUCT == "translationpro":
        title = "Bookstore" if OTHER else "Translation.Pro"
        tag = "stable" if VULN else "1.0.1"
        return (f"=== {title} ===\nContributors: Content Localized\nStable tag: {tag}\n\n== Changelog ==\n\n1.1\n\n"
                "Added ability to translate your posts/pages\n")
    if PRODUCT == "scck":
        who = "someone" if OTHER else "faaiq"
        newer = "" if VULN else "= 1.0.5 =\n* Escape output\n\n"
        return (f"=== Plugin Name ===\nContributors: {who}\nStable tag: trunk\n\n"
                "Best plugin for creating custom post type and fields. Very user friendly\n\n== Changelog ==\n\n"
                f"{newer}= 1.0.3 =\n* Meta fields\n\n= 1.0.2 =\n* List\n\n== Upgrade Notice ==\n\n= 1.0.4 =\n* Tested upto 4.5.3\n")
    if PRODUCT == "captcha":
        title = "Bookstore" if OTHER else ("Customizable Captcha and Contact us")
        tag = "" if FIRST else "0.7" if VULN else "0.8"
        return f"=== {title} ===\nContributors: Sreekanth Dayanand\nStable tag: {tag}\n"
    who = "someone" if OTHER else "bihosh"
    newer = "" if VULN else "= Version: 1.1.6 =\n* Escape output\n\n"
    return (f"=== Plugin Name ===\nContributors: {who}\nTags: WP Login Welcome Message, WP Login Message\n"
            f"Stable Tag: Trunk\n\n== Changelog ==\n\n{newer}= Version: 1.1.5 =\n* Pro version updated\n\n"
            "= Version: 1.1.4 =\n* Fixed\n")


def contact_form(name):
    # WordPress slashes request quotes before the plugin prints them
    shown = name.replace('"', '\\"') if VULN else html.escape(name)
    return ('<script >\nvar cccontact_form_in_tb_show = true;\n</script>\n'
            '<form id="cccontact_form" name="form1" method="post" action="">\n'
            f'<input type="text" name="cccontact_name" value="{shown}" id="cccontact_name" />\n</form>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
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
        if CATCHALL:
            self._send(200, f"<html><body>{html.escape(url.query)}</body></html>")
        elif url.path == f"{PREFIX}/wp-content/plugins/{slug}/{name}":
            self._send(200, readme(), "text/plain")
        elif url.path == f"{PREFIX}/wp-admin/admin-ajax.php":
            if PRODUCT != "captcha" or OTHER or AJAX == "inactive":
                self._send(400, "0")
            elif AJAX == "blocked":
                self._send(403, "Forbidden", "text/plain")
            elif query.get("action") == ["cccontact_tb_show_modal"]:
                self._send(200, contact_form(query.get("cccontact_name", [""])[0]))
            else:
                self._send(400, "0")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
