#!/usr/bin/env python3
# Plugin readmes read by the CVE-2024-13326/13327/13328/13331/13332 version tests.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("LOT5238_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")

# slug -> (readme file name, affected readme, later readme)
PLUGINS = {
    'ibuildapp': ('readme.txt',
        '=== iBuildApp ===\nContributors: iBuildApp\nRequires at least: 3.0\nStable tag: trunk\n\n== Description ==\n\niBuildApp for WordPress.\n\n== Changelog ==\n\n= 0.2.0 =\n* Changes.\n\n= 0.0.1 =\n* First release.\n',
        '=== iBuildApp ===\nContributors: iBuildApp\nRequires at least: 3.0\nStable tag: trunk\n\n== Description ==\n\niBuildApp for WordPress.\n\n== Changelog ==\n\n= 0.3.0 =\n* Changes.\n\n= 0.0.1 =\n* First release.\n'),
    'musicbox': ('README.txt',
        '=== Musicbox ===\nContributors: websitedesignby\nRequires at least: 3.0\nStable tag: 2.0.3\n\n== Description ==\n\nMusicbox for WordPress.\n\n== Changelog ==\n\n= 2.0.3 =\n* Changes.\n\n= 0.0.1 =\n* First release.\n',
        '=== Musicbox ===\nContributors: websitedesignby\nRequires at least: 3.0\nStable tag: 2.0.4\n\n== Description ==\n\nMusicbox for WordPress.\n\n== Changelog ==\n\n= 2.0.4 =\n* Changes.\n\n= 0.0.1 =\n* First release.\n'),
    'giga-messenger-bots': ('readme.txt',
        '=== Giga Messenger - Express ===\nContributors: tanng, rilwis\nRequires at least: 3.0\nStable tag: 2.3.1\n\n== Description ==\n\nGiga Messenger for WordPress.\n\n== Changelog ==\n\n= 2.3.1 =\n* Changes.\n\n= 0.0.1 =\n* First release.\n',
        '=== Giga Messenger - Express ===\nContributors: tanng, rilwis\nRequires at least: 3.0\nStable tag: 2.3.2\n\n== Description ==\n\nGiga Messenger for WordPress.\n\n== Changelog ==\n\n= 2.3.2 =\n* Changes.\n\n= 0.0.1 =\n* First release.\n'),
    'wp-dream-carousel': ('readme.txt',
        '=== Plugin Name ===\nContributors: neoloki\nRequires at least: 3.0\nStable tag: trunk\n\n== Description ==\n\nWP Dream Carousel creates a custom post type in which any number of images can be uploaded.\n\n== Changelog ==\n\n= 1.0.1b =\n* Changes.\n\n= 0.0.1 =\n* First release.\n',
        '=== Plugin Name ===\nContributors: neoloki\nRequires at least: 3.0\nStable tag: trunk\n\n== Description ==\n\nWP Dream Carousel creates a custom post type in which any number of images can be uploaded.\n\n== Changelog ==\n\n= 1.0.2 =\n* Changes.\n\n= 0.0.1 =\n* First release.\n'),
    'transfinanz': ('readme.txt',
        '=== TransFinanz ===\nContributors: KWMSources\nRequires at least: 3.0\nStable tag: 1.0.0\n\n== Description ==\n\nTransFinanz for WordPress.\n\n== Changelog ==\n\n= 1.0.0 =\n* Changes.\n\n= 0.0.1 =\n* First release.\n',
        '=== TransFinanz ===\nContributors: KWMSources\nRequires at least: 3.0\nStable tag: 1.0.1\n\n== Description ==\n\nTransFinanz for WordPress.\n\n== Changelog ==\n\n= 1.0.1 =\n* Changes.\n\n= 0.0.1 =\n* First release.\n'),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        plugin = PLUGINS.get(PRODUCT)
        if plugin and self.path == "/wp-content/plugins/%s/%s" % (PRODUCT, plugin[0]):
            self._send(200, plugin[1] if VULN_MODE else plugin[2])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
