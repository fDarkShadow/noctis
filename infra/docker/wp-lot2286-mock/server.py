#!/usr/bin/env python3
# WordPress sites carrying one of the plugins or the theme of CVE-2025-32304/32519/32587/32589/32595.
# MOCK_PRODUCT selects the slug. MOCK_MODE: vuln or patched (first version outside the range).
# MOCK_VARIANT: other (another product under the same path), echo (every page repeats the request),
# quiet (vulnerable release where the active proof is not possible: errors hidden, or no published post).
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "idonate")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")

KIND, TITLE, BAD, GOOD, README = {
    "church-management": ("plugin", "WPCHURCH", "2.7.0", "2.7.1", "readme.txt"),
    "idonate": ("plugin", "IDonate - Blood Donation, Request And Donor Management System", "2.1.19", "2.2.0", "readme.txt"),
    "wc-pickupp": ("plugin", "Pickupp Delivery for eCommerce Shops using WooCommerce", "2.4.3", "2.4.4", "readme.txt"),
    "flexi": ("plugin", "Flexi - Guest Submit", "4.28", "4.29", "README.txt"),
    "krowd": ("theme", "Krowd", "1.4.1", "1.5.0", "style.css"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD
if VARIANT == "other":
    TITLE = "Some Other Product"
ACTIVE = MODE == "vuln" and VARIANT == ""
ROOT = "/var/www/html/wp-content/plugins"


def release_file():
    if KIND == "theme":
        author = "Somebody" if VARIANT == "other" else "Gaviasthemes"
        return f"/*\nTheme Name: {TITLE}\nAuthor: {author}\nVersion: {VERSION}\n*/\n"
    return f"=== {TITLE} ===\nContributors: x\nStable tag: {VERSION}\n\n== Changelog ==\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, text, ctype="text/html"):
        data = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        folder = "themes" if KIND == "theme" else "plugins"
        if VARIANT == "echo":
            self._send(200, f"<p>You asked for {self.path}</p>")
        elif path == f"/wp-content/{folder}/{PRODUCT}/{README}":
            self._send(200, release_file(), "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        url = urlsplit(self.path)
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if VARIANT == "echo":
            self._send(200, f"<p>You asked for {self.path} with {raw}</p>")
        elif PRODUCT == "wc-pickupp" and url.path == "/" and ACTIVE and "pickupp_region" in form:
            # The real include warning, printed before the page.
            region = form["pickupp_region"]
            where = f"{ROOT}/wc-pickupp/config/{region}/production.php"
            self._send(200, f"<br />\n<b>Warning</b>:  include_once({where}): Failed to open stream\n<html></html>")
        elif PRODUCT == "idonate" and VARIANT != "other" and url.path == "/wp-admin/admin-ajax.php":
            self.states(form.get("country", ""))
        elif PRODUCT == "flexi" and VARIANT != "other" and url.path == "/wp-admin/admin-ajax.php" and url.query == "action=flexi_load_more":
            self.gallery(form.get("gallery_layout", ""))
        elif url.path == "/":
            self._send(200, "<html>home</html>")
        else:
            self._send(404, "Not found")

    def states(self, country):
        if MODE == "patched":
            self._send(200, "")  # 2.2.0 stops on anything but two letters
        elif VARIANT != "quiet" and country == "../states/BD":
            self._send(200, "null")
        else:
            self._send(200, "0")

    def gallery(self, layout):
        if MODE == "patched":
            layout = layout.rsplit("/", 1)[-1]  # a sanitised release keeps the last segment only
        if VARIANT == "quiet":
            self._send(200, json.dumps({"error": False, "msg": "", "count": 0}, separators=(",", ":")), "application/json")
        elif layout.rsplit("/", 1)[-1] == "basic" and "noctis" not in layout:
            msg = '<div class="flexi_responsive"></div>'
            self._send(200, json.dumps({"error": False, "msg": msg, "count": 1}, separators=(",", ":")), "application/json")
        else:
            self._send(500, "<p>There has been a critical error on this website.</p>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
