#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-13512, -13513, -13515, -13525 and -13622.

PRODUCT: cosign, clik, nouri, wdk or jabber. MODE: vuln (affected release) or patched (wdk announces 1.4.6;
the other four have no fixed release, so the plugin has been removed). PREFIX: subdirectory WordPress is
installed in. FOLDER: another plugin folder name (clik,
manual install). OTHER: another plugin's readme under the same path. CATCHALL: every path answers the same page
that echoes the path escaped. NOEXEC (nouri): the server does not run .phtml files.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "nouri")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
CATCHALL = os.environ.get("CATCHALL")
NOEXEC = os.environ.get("NOEXEC")

NOURI = "newsletters-from-rss-to-email-newsletters-using-nourish"
# slug, readme name, and the lines of the official readme that the checks read
PLUGINS = {
    "cosign": ("cosign-sso", "readme.txt", "=== CoSign Single Signon ===\nContributors: jiangxin\nStable tag: 0.3.1\n"),
    "clik": ("clikstats", "readme.txt", "=== Plugin Name ===\nContributors: codejunkie\nStable tag: 0.8\n\n"
             "clikStats is retrofitable pluggin that automatically logs the number of clicks within every post.\n"),
    "nouri": (NOURI, "readme.txt", "=== Plugin Name ===\nContributors: Petar Dzhambazov\nStable tag: trunk\n\n"
              "Turn any rss feed to newsletter\n"),
    "wdk": ("wpdirectorykit", "README.txt", "=== WP Directory Kit ===\nContributors: listingthemes\nStable tag: {tag}\n"),
    "jabber": ("jabberbenachrichtigung", "readme.txt", "=== Jabbernotification ===\nContributors: Missi\n"
               "Stable tag: 0.99-RC2\n"),
}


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
        path = unquote(urlsplit(self.path).path)
        slug, name, readme = PLUGINS[PRODUCT]
        base = f"{PREFIX}/wp-content/plugins/{os.environ.get('FOLDER', slug)}"
        removed = not VULN and not OTHER and PRODUCT != "wdk"
        template = f"{base}/templates/options.phtml"
        if CATCHALL:
            self._send(200, f"<!DOCTYPE html><html><body>{html.escape(path)}</body></html>")
        elif removed:
            self._send(404, "Not found", "text/plain")
        elif path == f"{base}/{name}":
            if OTHER:
                readme = "=== Bookstore ===\nContributors: someone\nStable tag: 1.0\n"
            self._send(200, readme.replace("{tag}", "1.4.5" if VULN else "1.4.6"), "text/plain")
        elif PRODUCT == "nouri" and not OTHER and not NOEXEC and (path == template or path.startswith(template + "/")):
            # the second form of the real template; the script then dies on wp_nonce_field(), hence the 500
            self._send(500, '<div id="nourish_settings" class="wrap">\n<div id="nourish_result"></div>\n'
                       f'<form action="{path}" method="post"  id="nourish_admin_form">\n<a name="nourish_anchor"></a>\n')
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
