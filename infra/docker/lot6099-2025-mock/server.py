#!/usr/bin/env python3
# Mock of the readme files of five WordPress plugins (lot 6099); PRODUCT selects one.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "mojo")
PREFIX = os.environ.get("PREFIX", "")

# key: (slug, header, contributor, summary, stable tag, affected release, later hypothetical release, changelog)
PRODUCTS = {
    "mojo": ("mojo-under-construction", "Mojo Under Construction", "mojowill",
             'Easily create a "Coming Soon" page for your WordPress site.', "trunk", "1.1.2", "1.1.3",
             "= 1.0.0 =\n* First forked version, takes original plugin at v1.13.\n\n= {v} =\n* Change\n"),
    "corona": ("coronavirus-data-widgets", "Coronavirus (COVID-19) Outbreak Data Widgets", "khushwantsidhu",
               "Coronavirus Tracker plugin shortcodes.", "trunk", "1.1.1", "1.1.2",
               "**Version 1.0**\n--Initial Release---\n\n= Version {v} | 02/07/2020 =\n* Change\n"),
    "fcr": ("first-comment-redirect", "First Comment Redirect", "robin90",
            "Redirects commenter to your desired page.", "{v}", "1.0.3", "1.0.4", "= 1.0 =\n* Initial Public Release\n"),
    "nofollow": ("nofollow-free", "Plugin Name", "michelem",
                 'NoFollow Free removes the "nofollow" tag from your Wordpress blog\'s comments.', "{v}", "1.6.3", "1.6.4",
                 "= 1.0 =\n* Add your band after:\n\n    <body>\n"),
    "spider": ("spiderdisplay", "SpiderDisplay", "fyljp", "This plugin records Search Engine visits.", "{v}", "1.9.1",
               "1.9.2", "= 1.9 =\n* Fix\n"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        slug, header, who, summary, tag, affected, later, log = PRODUCTS[PRODUCT]
        version = affected if VULN else later
        readme = (f"\ufeff=== {header} ===\nContributors: {who}\nStable tag: {tag.format(v=version)}\n\n{summary}\n\n"
                  f"== Description ==\n\n{summary}\n\n== Changelog ==\n\n{log.format(v=version)}\n== Screenshots ==\n1. Page\n")
        if os.environ.get("CATCHALL"):
            # answers every path with the same HTML page quoting the readme
            return self._send(200, f"<!DOCTYPE html><html><body><pre>\n{readme}</pre></body></html>", "text/html")
        if self.path != f"{PREFIX}/wp-content/plugins/{slug}/readme.txt":
            return self._send(404, "Not found")
        if os.environ.get("OTHER"):
            return self._send(200, "=== Another Plugin ===\nContributors: someone\nStable tag: 1.0.0\n\n== Changelog ==\n\n= 1.0.0 =\n")
        self._send(200, readme)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
