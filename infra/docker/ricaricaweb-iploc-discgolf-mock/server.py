#!/usr/bin/env python3
"""Three WordPress plugins that deserialise visitor input (CVE-2024-48026, -48028, -48030).

POI_PRODUCT: disc | iploc | telecash.
POI_MODE: vuln | php5 (telecash, PHP 5 output) | patched | present (plugin served, flaw not reachable) | errors (every request
carrying a cookie fails) | other (another site, every cookie request fails)."""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("POI_PRODUCT", "iploc")
MODE = os.environ.get("POI_MODE", "patched")
SLUG = {"disc": "disc-golf-manager", "iploc": "ip-loc8", "telecash": "telecash-ricaricaweb"}[PRODUCT]
COOKIE = {"disc": "disc_golf_flash", "iploc": "iploc8", "telecash": None}[PRODUCT]
BASE = f"/wp-content/plugins/{SLUG}/"
README = {
    "disc": ("readme.txt", "=== Disc Golf Manager ===\nStable tag:  Trunk\n"),
    "iploc": ("readme.txt", "=== IP Loc8 ===\nStable tag: %s\n" % ("1.2" if MODE == "patched" else "1.1")),
    "telecash": ("readme.md", "# Telecash Ricaricaweb\n\nImplements the Ricaricaweb payment page\n"),
}[PRODUCT]
INSTALLED = MODE in ("vuln", "php5", "present", "errors") or (MODE == "patched" and PRODUCT == "iploc")


def decode(value):
    try:
        return base64.b64decode(unquote(value)).decode("latin-1")
    except ValueError:
        return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        cookie = self.headers.get("Cookie", "")
        if cookie and MODE in ("errors", "other"):
            self._send(500, "Error")
        elif url.path == "/":
            value = cookie.partition(f"{COOKIE}=")[2].split(";")[0]
            if MODE == "vuln" and COOKIE and 'O:8:"DateTime":0:{}' in decode(value):
                self._send(500, "<p>There has been a critical error on this website.</p>")
            else:
                self._send(200, "<html><body>Home</body></html>")
        elif INSTALLED and url.path == BASE + README[0]:
            self._send(200, README[1], "text/plain")
        elif INSTALLED and PRODUCT == "telecash" and url.path == BASE + "javascript/editor.js.php":
            data = decode(parse_qs(url.query).get("its", [""])[0])
            found = re.search('O:9:"Exception":1:\\{s:10:"\x00\\*\x00message";s:14:"([A-Za-z0-9]{14})";\\}', data)
            text = ""
            if MODE == "php5" and found:
                text = f"exception 'Exception' with message '{found.group(1)}' in /var/www/html{url.path}:2"
            elif MODE == "vuln" and found:
                text = f"Exception: {found.group(1)} in /var/www/html{url.path}:2\nStack trace:\n#0 {{main}}"
            self._send(200, f"tinymce.PluginManager.add('TelecashRicaricaweb', {{ values: [{text}] }});")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
