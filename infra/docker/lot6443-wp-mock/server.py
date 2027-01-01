#!/usr/bin/env python3
"""WordPress plugin mock for lot 6443.

MOCK_CASE: woo-product-filter | depicter | tutor | learnpress | webp-express.
MOCK_MODE: vuln, patched, other (another plugin's readme), stale (fixed release, Stable tag lagging behind),
catchall (every URL answers 200 with the same page), inactive (depicter: action not registered),
versiononly (learnpress/webp-express: flaw not reachable, old readme), denied (webp-express: config refused).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

CASE = os.environ.get("MOCK_CASE", "")
MODE = os.environ.get("MOCK_MODE", "patched")
PLUGINS = {
    "woo-product-filter": ("Product Filter by WBW", "readme.txt", "3.0.0", "3.0.1"),
    "depicter": ("Depicter \u2014 Popup & Slider Builder", "readme.txt", "4.0.7", "4.7.0"),
    "tutor": ("Tutor LMS - eLearning and online course solution", "readme.txt", "3.8.3", "3.9.0"),
    "learnpress": ("LearnPress - WordPress LMS Plugin", "readme.txt", "4.2.9.4", "4.3.0"),
    "webp-express": ("WebP Express", "README.txt", "0.25.9", "0.25.10"),
}
CONFIG = '{\n    "operation-mode": "varied-image-responses",\n    "destination-folder": "separate"\n}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, "<html>Welcome</html>", "text/html")
        url = urlsplit(self.path)
        name, readme, old, fixed = PLUGINS[CASE]
        if url.path == f"/wp-content/plugins/{CASE}/{readme}":
            title = "Another Plugin" if MODE == "other" else name
            fix = MODE in ("patched", "stale")
            version = fixed if fix else old
            tag = old if MODE == "stale" else version
            heading = f"###{version}" if CASE == "depicter" else f"= {version} ="
            return self._send(200, f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n{heading}\n* notes\n")
        if CASE == "depicter" and url.path == "/wp-admin/admin-ajax.php":
            action = parse_qs(url.query).get("action", [""])[0]
            if MODE == "inactive" or action != "depicter-document-rules-show":
                return self._send(400, "0")
            return self._send(401, '{"errors":"Not an authorized user."}', "application/json")
        if CASE == "webp-express" and url.path == "/wp-content/webp-express/config/config.json":
            if MODE == "vuln":
                return self._send(200, CONFIG, "application/json")
            if MODE == "denied":
                return self._send(403, "Forbidden")
        return self._send(404, "Not found")

    def do_POST(self):
        if MODE == "catchall":
            return self.do_GET()
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if CASE != "learnpress" or urlsplit(self.path).path != "/wp-json/lp/v1/load_content_via_ajax/" or MODE not in ("vuln", "patched"):
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if MODE == "patched":
            message = "Error: invalid nonce!"
        elif '"method":"render_edit_course_curriculum"' in data:
            message = "Course not found"
        else:
            message = "Error: callback is not register!"
        return self._send(200, '{"status":"error","message":"%s","data":{}}' % message, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
