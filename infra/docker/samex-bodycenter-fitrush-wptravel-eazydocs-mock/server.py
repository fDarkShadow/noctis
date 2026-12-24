#!/usr/bin/env python3
"""WordPress mock: Samex, BodyCenter and Fitrush theme stylesheets, WP Travel and EazyDocs. WP_PRODUCT picks one,
WP_VARIANT is "", "other" or "noreadme". No state: nothing can be changed."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")
NONCE = "134dc028ce"

# folder, theme name, vulnerable version, fixed version
THEMES = {
    "samex": ("samex", "SNS Samex", "2.6", "2.7"),
    "bodycenter": ("bodycenter", "SNS BodyCenter", "2.4", "2.5"),
    "fitrush": ("bw-fitrush", "Fitrush", "1.3.4", "1.3.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if PRODUCT in THEMES:
            slug, name, old, new = THEMES[PRODUCT]
            if VARIANT == "other":
                name = "Another Shop"
            if url.path == f"/wp-content/themes/{slug}/style.css":
                return self._send(200, f"/*\nTheme Name: {name}\nVersion: {old if VULN else new}\n*/\n", "text/css")
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if PRODUCT == "wptravel":
            if url.path == "/" and VARIANT != "nowidget":
                return self._send(200, '<html><link href="/wp-content/plugins/wp-travel/app/build/a.css">'
                                       f'<script>var _wp_travel = {{"_nonce":"{NONCE}","ajax_url":"x"}};</script></html>')
            if url.path == "/wp-content/plugins/wp-travel/readme.txt" and VARIANT != "noreadme":
                version = "7.8.0" if VULN else "7.8.1"
                return self._send(200, f"=== WP Travel - Best Travel Booking ===\nStable tag: {version}\n", "text/plain")
            if url.path == "/wp-admin/admin-ajax.php" and query.get("action") == "wptravel_get_settings":
                if query.get("_nonce") != NONCE:
                    body = '{"success":false,"data":[{"code":"WP_TRAVEL_INVALID_NONCE"}]}'
                elif VULN:
                    body = ('{"success":true,"data":{"code":"WP_TRAVEL_SETTINGS","message":"Settings loaded.",'
                            '"settings":{"currency":"USD"}}}')
                else:
                    body = '{"result":"Authentication error"}'
                return self._send(200, body, "application/json")
        if PRODUCT == "eazydocs":
            if url.path == "/":
                return self._send(200, '<html><link href="/wp-content/plugins/eazydocs/assets/css/frontend.css"></html>')
            if url.path == "/wp-content/plugins/eazydocs/readme.txt" and VARIANT != "noreadme":
                return self._send(200, "=== EazyDocs - Knowledge base ===\nStable tag: 2.3.x\n", "text/plain")
            if url.path == "/wp-admin/admin-post.php":
                # only the single-post branch with a post number that cannot exist redirects
                if VULN and query.get("Last_Child_Delete") == "yes" and re.fullmatch(r"2[01]\d{8}", query.get("ID", "")):
                    host = self.headers.get("Host", "localhost")
                    return self._send(302, "", headers=[("Location", f"http://{host}/wp-admin/admin.php?page=eazydocs")])
                return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
