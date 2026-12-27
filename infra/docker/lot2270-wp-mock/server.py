#!/usr/bin/env python3
"""WordPress mocks for CVE 2025 lot 2270: WP_PRODUCT picks the product, WP_MODE vuln|patched, WP_VARIANT a special case."""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve   # provided by noctis/py-mock-base

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")

# product -> (slug, readme file, readme title, vulnerable version, fixed version)
PLUGINS = {
    "realty": ("realty-workstation", "README.txt", "Realty Workstation", "1.0.45", "1.0.46"),
    "bookpress": ("book-press", "README.txt", "BookPress - For Book Authors", "1.2.7", "1.2.8"),
    "quizmaker": ("quiz-maker", "README.txt", "Quiz Maker", "6.6.8.7", "6.6.8.8"),
    "cardgate": ("cardgate", "readme.txt", "CardGate Payments for WooCommerce", "3.2.1", "3.2.2"),
}
# product -> (anonymous action the vulnerable build registers, its reply)
ACTIONS = {
    "realty": ("workstation_public_ajax", '{"msg":"Something was wrong"}'),
    "bookpress": ("update_element_page_unmber", ""),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if VARIANT == "other":
            return self._send(404, "Not found")
        if PRODUCT == "traveler" and path == "/wp-content/themes/traveler/style.css":
            version = "3.2.0" if VULN else "3.2.1"
            return self._send(200, f"/*\nTheme Name: Traveler\nAuthor: Shinetheme\nVersion: {version}\n*/\n", "text/css")
        if PRODUCT in PLUGINS:
            slug, name, title, old, new = PLUGINS[PRODUCT]
            if path == f"/wp-content/plugins/{slug}/{name}" and VARIANT != "noreadme":
                return self._send(200, f"=== {title} ===\nStable tag: {old if VULN else new}\n\n== Description ==\n", "text/plain")
        return self._send(404, "Not found")

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        action = urllib.parse.parse_qs(body).get("action", [""])[0]
        if VARIANT == "other" or path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if VARIANT == "catchall":
            return self._send(200, ACTIONS.get(PRODUCT, ("", ""))[1])
        if VULN and PRODUCT in ACTIONS and action == ACTIONS[PRODUCT][0]:
            return self._send(200, ACTIONS[PRODUCT][1])
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
