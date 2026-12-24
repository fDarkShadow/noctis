#!/usr/bin/env python3
# WordPress sites carrying one of the themes of CVE-2025-49282/49295/49296/49297/49359.
# MOCK_PRODUCT selects the theme. MOCK_MODE: vuln or patched (first version outside the range).
# MOCK_VARIANT: other (another theme under the same path), vendor (same name, other author),
# blocked (Magze on a WordPress that refuses the traversal), catchall (every POST returns an OPML export).
# MOCK_PREFIX: sub-directory install.
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "magze")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
NONCE = "0a1b2c3d4e"

TITLE, VENDOR, BAD, GOOD = {
    "magze": ("Magze", "Unfoldwp", "1.0.9", "1.0.10"),
    "mediclinic": ("MediClinic", "Mikado Themes", "2.1", "2.2"),
    "grandprix": ("GrandPrix", "Mikado Themes", "1.6", "1.6.1"),
    "grillandchow": ("Grill and Chow", "Mikado Themes", "1.6", "1.6.1"),
    "shieldgroup": ("ShieldGroup", "AncoraThemes", "2.13", "2.14"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD
if VARIANT == "other":
    TITLE, VENDOR = "Some Other Theme", "Somebody"
elif VARIANT == "vendor":
    VENDOR = "Somebody"

OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links</title>\n'
        '\t\t<dateCreated>Thu, 24 Dec 2026 10:00:00 GMT</dateCreated>\n\t</head>\n\t<body>\n</body>\n</opml>\n')


def php_json(value):
    return json.dumps(value, separators=(",", ":")).replace("/", "\\/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, data, ctype):
        data = data.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == f"{PREFIX}/wp-content/themes/{PRODUCT}/style.css":
            self._send(200, f"/*\nTheme Name: {TITLE}\nAuthor: {VENDOR}\nVersion: {VERSION}\nText Domain: {PRODUCT}\n*/\n", "text/css")
        elif PRODUCT == "magze" and path == f"{PREFIX}/":
            self._send(200, f'<html><script>var MagzeVars = {{"load_post_nonce":"{NONCE}"}};</script></html>', "text/html")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if VARIANT == "catchall":
            self._send(200, php_json({"success": True, "data": {"content": [OPML]}}), "application/json")
            return
        if (PRODUCT != "magze" or urlsplit(self.path).path != f"{PREFIX}/wp-admin/admin-ajax.php"
                or form.get("action") != ["magze_load_posts"]):
            self._send(400, "0", "text/html")
            return
        if form.get("load_post_nonce") != [NONCE]:
            self._send(403, "-1", "text/html")
            return
        template = form.get("template", [""])[0]
        content = ""
        if MODE != "patched" and VARIANT != "blocked" and template == "../" * 6 + "wp-links-opml":
            content = OPML
        elif MODE == "patched" and template not in [f"archive_style_{i}" for i in range(1, 10)]:
            self._send(200, php_json({"success": False, "data": [{"code": "500", "message": "Template Not Found"}]}), "application/json")
            return
        self._send(200, php_json({"success": True, "data": {"content": [content]}}), "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
