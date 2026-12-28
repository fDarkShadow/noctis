#!/usr/bin/env python3
"""WordPress mock for the SmartMag, CFDB7 and iPanorama 360 (CVE-2024-38690) tests.

MOCK_PRODUCT: smartmag | cfdb7 | ipano.   LOT5391_MODE: vuln | patched.
MOCK_MODE: (empty) | subdir (WordPress under /wordpress) | other (catch-all site that is not the product)
           | child (a SmartMag child theme) | allactive (iPanorama: no deactivated tour) | noreadme (readme blocked)
           | gap (a deleted tour before the deactivated one) | full (tours 1 to 10 all active)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5391_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "ipano")
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = "/wordpress" if MODE == "subdir" else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj):
        # PHP escapes slashes in JSON
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json; charset=UTF-8")

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, '{"id":"1","welcome":true}')
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        return getattr(self, "_" + PRODUCT)(url.path[len(PREFIX):], parse_qs(url.query))

    do_HEAD = do_GET

    def _smartmag(self, path, q):
        if path != "/wp-content/themes/smart-mag/style.css":
            return self._send(404, "Not found")
        name = "SmartMag Child" if MODE == "child" else "SmartMag"
        ver = "10.0.1" if VULN else "10.1.0"
        css = f"/*\r\nTheme Name: {name}\r\nAuthor: ThemeSphere\r\nVersion: {ver}\r\n*/\r\n"
        return self._send(200, css, "text/css")

    def _cfdb7(self, path, q):
        if path != "/wp-content/plugins/contact-form-cfdb7/readme.txt":
            return self._send(404, "Not found")
        ver = "1.2.6.8" if VULN else "1.2.7"
        text = f"=== Contact Form 7 Database Addon - CFDB7 ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n* Change\n"
        return self._send(200, text, "text/plain")

    def _ipano(self, path, q):
        if path == "/wp-content/plugins/ipanorama-360-virtual-tour-builder-lite/readme.txt" and MODE != "noreadme":
            ver = "1.8.3" if VULN else "1.8.4"
            text = f"=== iPanorama 360 -  WordPress Virtual Tour Builder ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver}\n* Fix\n"
            return self._send(200, text, "text/plain")
        route = q.get("rest_route", [""])[0]
        if path != "/" or not route.startswith("/ipanorama/v1/"):
            return self._send(404, "Not found")
        if route == "/ipanorama/v1/items/":
            tours = [{"value": "", "label": "None"}, {"value": "1", "label": "Lobby"}]
            if MODE == "allactive":
                tours.append({"value": "2", "label": "Draft"})
            if MODE == "full":
                tours += [{"value": str(i), "label": "Tour"} for i in range(2, 11)]
            return self._json(200, tours)
        tour = route.rsplit("/", 1)[1]
        # tour 1 is active, tour 2 was deleted (only with gap), tour 3 or 2 is switched off
        off = "3" if MODE == "gap" else "2"
        if tour == "1" or (tour == off and (VULN or MODE == "allactive")):
            return self._json(200, {"autoLoad": True, "sceneId": "scene-1", "scenes": {"scene-1": {"imageFront": "/a.jpg"}}})
        return self._send(404, "null", "application/json; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
