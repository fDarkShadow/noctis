#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-23610, -23611, -23612, -23614 and -23616: the files their tests read.

PRODUCT: events, whcache, pixobe, logins or canalplan. MODE: vuln (last affected release), patched (a
hypothetical later, escaped one). PREFIX: subdirectory WordPress is installed in. OTHER: another product's
files under the same paths. NOPHP: direct requests to plugin PHP files are refused.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "events")
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER")
NOPHP = os.environ.get("NOPHP")
PLUGINS = PREFIX + "/wp-content/plugins/"


def files(query):
    """Paths under wp-content/plugins served for PRODUCT."""
    if PRODUCT == "events":
        version = "1.3.3" if VULN else "1.3.4"
        title = "Bookstore" if OTHER else "Ultimate Events"
        return {"ultimate-events/README.txt":
                f"=== {title} ===\nPlugin Name: {title}\nVersion: {version}\nStable tag: trunk\n"}
    if PRODUCT == "whcache":
        newer = "" if VULN else "= 1.1.3 =\n* escape output\n"
        title = "Bookstore" if OTHER else "WH Cache & Security"
        return {"wh-cache-and-security/readme.txt":
                f"=== {title} ===\nContributors: WebHue\nStable tag: 4.3\n\n== Changelog ==\n\n"
                f"= 1.0.9 =\n* a\n= 1.1.1 =\n* fix nginx server rewrite\n{newer}"}
    if PRODUCT == "pixobe":
        value = query.get("id", [""])[0]
        if not VULN:
            value = html.escape(value, quote=True)
        title = "Bookstore" if OTHER else "Pixobe Cartography"
        tag = "bookstore-admin" if OTHER else "pixobe-cartography-admin"
        out = {"pixobe-cartography/readme.txt": f"=== {title} ===\nStable tag: {'1.0.1' if VULN else '1.0.2'}\n"}
        if not NOPHP:
            out["pixobe-cartography/includes/partials/admin_add_page.php"] = f'\n    <{tag} id="{value}"></{tag}>\n'
        return out
    if PRODUCT == "logins":
        version = "1.0.0" if VULN else "1.0.1"
        title = "Bookstore" if OTHER else "WordPress Additional Logins"
        out = {"wp-additional-logins/readme.txt": f"=== {title} ===\nContributors: niksudan\n"}
        if not NOPHP:
            out["wp-additional-logins/views/header.php"] = (
                f'<h2><span class="dashicons"></span> {title}</h2>\n<p>Plugin by someone | Version {version}</p>')
        return out
    version = "5.31" if VULN else "5.32"
    title = "Bookstore" if OTHER else "Canalplan"
    return {"canalplan-ac/readme.txt":
            f"=== {title} ===\n\nContributors: SteveAtty\nTags: crosspost, Canalplan AC\nStable tag: {version}\n"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        body = None
        if url.path.startswith(PLUGINS):
            body = files(parse_qs(url.query)).get(url.path[len(PLUGINS):])
        if body is None:
            self._send(404, "Not found", "text/plain")
        else:
            self._send(200, body, "text/plain" if url.path.endswith(".txt") else "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
