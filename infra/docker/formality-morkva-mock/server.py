#!/usr/bin/env python3
"""WordPress-like mock for CVE-2025-24685 (Morkva UA Shipping) and CVE-2025-24690 (Formality).

Answers reproduce what a local WordPress returned with the vulnerable and fixed plugin releases.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")  # vuln | patched | hidden-vuln | other | errors | no-crash
PREFIX = os.environ.get("LOT_PREFIX", "")     # WordPress installed in a subdirectory, e.g. /blog
PRODUCT = os.environ.get("LOT_PRODUCT", "")   # morkva | formality

DOWNLOAD = "/wp-content/plugins/formality/includes/tools/download.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        url = url._replace(path=url.path[len(PREFIX):])
        readme = self._readme(url.path)
        if readme:
            return self._send(200, readme, "text/plain")
        if PRODUCT == "formality" and url.path == DOWNLOAD and MODE in ("vuln", "patched"):
            root = parse_qs(url.query).get("wproot", [""])[0]
            if MODE == "vuln" and root == "../../../../..":
                target = "http://site/wp-login.php?redirect_to=download.php&reauth=1"
                return self._send(302, "", headers=[("Location", target)])
            return self._send(200, "404 &#8212; WP not found.")
        if url.path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")

    def _readme(self, path):
        old, new = {"morkva": ("1.0.18", "1.0.20"), "formality": ("1.5.7", "1.5.8")}.get(PRODUCT, ("", ""))
        if PRODUCT == "morkva":
            wanted, title = "/wp-content/plugins/morkva-ua-shipping/README.txt", "morkva UA Shipping"
        else:
            wanted, title = "/wp-content/plugins/formality/readme.txt", "Formality"
        if path != wanted:
            return ""
        if MODE == "other":
            return "=== Some Other Plugin ===\nStable tag: 1.0.0\n"
        if MODE == "errors":
            return ""
        return "=== %s ===\nStable tag: %s\n" % (title, old if MODE == "hidden-vuln" or MODE == "vuln" else new)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = parse_qs(body)
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "errors":  # a site whose every AJAX call fails
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        ours = form.get("action") == ["mrkv_ua_ship_create_invoice"]
        if PRODUCT != "morkva" or MODE not in ("vuln", "patched", "no-crash") or not ours:
            return self._send(400, "0")
        if MODE == "patched":
            return self._send(403, '{"success":false,"data":"Invalid nonce."}', "application/json")
        # as the plugin does: nothing happens without an order id, and a real carrier name loads fine
        key = form.get("current_ship_key", [""])[0]
        if MODE == "vuln" and form.get("order_id") and key.startswith("noctis-absent-"):
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        return self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
