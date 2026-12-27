#!/usr/bin/env python3
"""XStore theme and XStore Core (CVE-2024-33553, 33556, 33560, 33561).

XSTORE_MODE: vuln | patched | off (version files only) | catchall (same page for every path)
| opml_everywhere (style.css, then the OPML document for every admin-ajax request).
XSTORE_README / XSTORE_THEME: release announced by the plugin readme / theme style.css (not served when empty;
both default to 5.3.5 / 9.3.5 when vuln and 5.3.9 / 9.3.9 when patched). XSTORE_PREFIX: WordPress sub-directory.
XSTORE_AJAX_STATUS: status of the admin-ajax reply holding the OPML document (400 when PHP buffers its output).
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XSTORE_MODE", "patched")
VULN_IMAGE = MODE in ("vuln", "off")
README = os.environ.get("XSTORE_README", "5.3.5" if VULN_IMAGE else "5.3.9")
THEME = os.environ.get("XSTORE_THEME", "9.3.5" if VULN_IMAGE else "9.3.9")
PREFIX = os.environ.get("XSTORE_PREFIX", "")
AJAX = int(os.environ.get("XSTORE_AJAX_STATUS", "200"))
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><!-- generator="WordPress/6.8" --></head>\n<body></body></opml>\n0'
EXCEPTION = re.compile(
    'a:1:{s:4:"auth";a:1:{s:8:"provider";O:9:"Exception":1:{s:10:"\\x00\\*\\x00message";s:([0-9]+):"([^"]*)";}}}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _notice(self, opauth):
        try:
            raw = base64.b64decode(opauth).decode()
        except ValueError:
            return ""
        m = EXCEPTION.fullmatch(raw)
        if MODE == "vuln" and m and int(m.group(1)) == len(m.group(2)):
            return "Can't login with. Exception: " + m.group(2) + " in /var/www/html/index.php:6 Please, try again later."
        return ""

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, "<html><body><h1>Welcome</h1></body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/et-core-plugin/readme.txt" and README:
            return self._send(200, f"=== XStore Core ===\nStable tag: {README}\n", "text/plain")
        if path == "/wp-content/themes/xstore/style.css" and THEME:
            return self._send(200, f"/*\nTheme Name: XStore\nVersion: {THEME}\n*/\n", "text/css")
        if path == "/wp-admin/admin-ajax.php":
            helper = query.get("helper", [""])[0]
            if MODE == "opml_everywhere" or (MODE == "vuln" and helper == "../" * 6 + "wp-links-opml"):
                return self._send(AJAX, OPML, "text/xml")
            if MODE == "vuln" and helper == "../" * 6 + "wp-includes/version":
                return self._send(400, "0")
            if MODE == "vuln" and helper:
                return self._send(500, "<p>There has been a critical error on this website.</p>")
            return self._send(400, "0")
        if path in ("/", "/my-account/", "/shop/"):
            opauth = query.get("opauth", [""])[0]
            note = self._notice(opauth) if opauth else ""
            box = f'<ul class="woocommerce-error"><li>{note}</li></ul>' if note else ""
            return self._send(200, f"<html><body>{box}<h1>My account</h1></body></html>")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
