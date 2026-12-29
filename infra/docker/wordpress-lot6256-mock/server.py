#!/usr/bin/env python3
"""WordPress mock for the lot 6256 tests (CVE-2025-68524, 68538, 68835, 68836, 68838).

MOCK_PRODUCT: avante, craft, ravpage, tocc or mpd. MOCK_MODE: vuln, patched or other (another product under the same
path); ravpage also has old (the 2013 release 2.4). MOCK_PREFIX puts the site in a sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "avante")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
FIXED = MODE == "patched"
OTHER = MODE == "other"


def style(name, version, author):
    return f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {version}\n*/\n"


def readme(title, tags, version):
    return f"=== {title} ===\nTags: {tags}\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Release.\n"


def files():
    if PRODUCT == "avante":
        if OTHER:  # the unrelated old theme that uses the same directory
            return {"/wp-content/themes/avante/style.css": style("avante", "1.42", "Jai Nischal Verma")}
        version = "3.0.5" if FIXED else "3.0.4"
        return {"/wp-content/themes/avante/style.css": style("Avante", version, "ThemeGoods")}
    if PRODUCT == "craft":
        name = "Craftsman" if OTHER else "CraftCoffee"
        version = "2.3.7" if FIXED else "2.3.6"
        return {"/wp-content/themes/craftcoffee/style.css": style(name, version, "ThemeGoods")}
    if PRODUCT == "ravpage":
        if MODE == "old":
            body = readme("Plugin Name", "ravpage", "2.4")
        else:
            body = readme("ravpage", "another" if OTHER else "ravpage, landing page", "2.41" if FIXED else "2.33")
        return {"/wp-content/plugins/ravpage/readme.txt": body}
    if PRODUCT == "tocc":
        title = "Another Plugin" if OTHER else "Table of Contents Creator"
        body = readme(title, "table of contents", "1.6.5" if FIXED else "1.6.4.1")
        return {"/wp-content/plugins/table-of-contents-creator/readme.txt": body}
    title = "Another Plugin" if OTHER else "ExpressTechSoftwares Addon for MemberPress and Discord"
    body = readme(title, "memberpress", "1.1.5" if FIXED else "1.1.4")
    return {"/wp-content/plugins/expresstechsoftwares-memberpress-discord-add-on/README.txt": body}


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        body = files().get(path[len(PREFIX):]) if path.startswith(PREFIX + "/") else None
        if body is None:
            self._send(404, "Not found")
        else:
            self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
