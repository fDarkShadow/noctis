#!/usr/bin/env python3
"""WordPress mock for CVE-2025-24594, 24642, 24643 and 24697.

LOT_MODE: vuln | patched | blocked (affected readme, probe answers 403) | inactive (affected
readme, plugin not loaded) | other | echo (every reply echoes the request raw).
LOT_PRODUCT: linet | sdfi | guppy | arpg; LOT_SUBDIR serves WordPress under that directory.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("LOT_MODE", "patched")
PRODUCT = os.environ.get("LOT_PRODUCT", "")
SUBDIR = os.environ.get("LOT_SUBDIR", "")

# product -> (slug, readme title, affected version, fixed version)
PLUGINS = {
    "linet": ("linet-erp-woocommerce-integration", "Linet ERP-Woocommerce Integration Plugin", "3.5.7", "3.5.8"),
    "sdfi": ("setup-default-feature-image", " Setup Default Featured Image", "1.1", "1.3"),
    "guppy": ("wpguppy-lite", "One to one user Chat by WPGuppy", "1.1.0", "1.1.1"),
    "arpg": ("awesome-responsive-photo-gallery", "Image Gallery - Responsive Photo Gallery", "1.0.5", "1.2"),
}


def readme(title, version):
    if PRODUCT == "linet":
        # the real releases of that time carry a wrong stable tag
        return ("=== %s ===\nStable tag: 5.7\n\n== Changelog ==\n\n- 2024.12.18 - version %s =\n"
                "* fix\n\n- 2024.09.19 - version 3.5.6 =\n* fix\n" % (title, version))
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* fix\n" % (title, version, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, data):
        self._send(code, json.dumps(data, separators=(",", ":")), "application/json; charset=UTF-8")

    def _path(self):
        path = urlsplit(self.path).path
        if not SUBDIR:
            return path
        return path[len(SUBDIR):] if path.startswith(SUBDIR + "/") else None

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "<html>%s</html>" % unquote(unquote(self.path)))
        path = self._path()
        if path is None or MODE == "other":
            if path and path.endswith("readme.txt"):
                return self._send(200, "=== Akismet Anti-spam ===\nStable tag: 0.1\n", "text/plain")
            return self._send(404, "Not found")
        slug, title, old, new = PLUGINS[PRODUCT]
        if path == "/wp-content/plugins/%s/readme.txt" % slug:
            return self._send(200, readme(title, new if MODE == "patched" else old), "text/plain")
        route = parse_qs(urlsplit(self.path).query).get("rest_route", [""])[0]
        if PRODUCT == "guppy" and route == "/guppylite/v2/load-guppy-support-users":
            if MODE == "vuln":
                return self._json(200, {"type": "success", "supportUsers": {}})
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            if MODE == "inactive":
                return self._json(404, {"code": "rest_no_route", "message": "No route", "data": {"status": 404}})
            return self._json(401, {"code": "invalid_token", "message": "Authentication failed",
                                    "data": {"type": "error", "status": 401}})
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "echo":
            return self._send(200, "<html>%s</html>" % unquote_plus(data))
        if self._path() != "/wp-admin/admin-ajax.php" or MODE == "other":
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        form = parse_qs(data)
        action = form.get("action", [""])[0]
        if MODE != "inactive":
            if PRODUCT == "arpg" and MODE == "vuln" and action == "arpg_process_gallery_option":
                name = form.get("awsmgallery", [""])[0]
                title = " ".join(part.capitalize() for part in re.split("_", name))
                return self._send(200, '<div id="settinggallerydiv">\n<input type="text" name="gallery_name" '
                                       'id="gallery_name" value="%s">\n</div>' % title)
            if PRODUCT == "sdfi" and action == "wdfi_addnewrule_get_taxonmy":
                if MODE == "vuln":
                    return self._send(200, '<div class="wdfi_addnewrule_get_taxonmy">\n</div>')
                return self._json(200, {"success": False, "data": "Nonce verification failed."})
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
