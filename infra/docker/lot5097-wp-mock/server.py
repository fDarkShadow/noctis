#!/usr/bin/env python3
# Mock of five WordPress plugins with reflected cross-site scripting: Campus Explorer Widget (CVE-2024-49660),
# leenk.me (CVE-2024-49661), Simple Load More (CVE-2024-49662), uCAT Next Story (CVE-2024-49663) and chatplusjp
# (CVE-2024-49664). MOCK_PRODUCT picks one. No fixed release exists: "patched" is a later release with the
# URL escaped. MOCK_MODE: vuln, patched, other (another plugin's readme), catchall (every path answers the same
# page), noshortcode (Simple Load More installed but no page shows its button).
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "campus")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug, readme title, Stable tag (vulnerable), changelog version (vulnerable), later version
PLUGINS = {
    "campus": ("campus-explorer-widget", "Campus Explorer Widget", "trunk", "1.4", "1.5"),
    "leenkme": ("leenkme", "leenk.me", "2.16.0", "2.16.0", "2.16.1"),
    "slm": ("simple-load-more", "Simple Load More", "1.1", "1.0", "1.0.1"),
    "ucat": ("ucat-next-story", "uCAT - Next Story", "2.0.0", "05/05/2022 - version 2.0.0", "2.0.1"),
    "cpj": ("chatplusjp", "chatplusjp", "1.0.2", "1.0.2", "1.0.3"),
}
SLUG, TITLE, STABLE, LOG, LATER = PLUGINS[PRODUCT]


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* First release\n"
    stable, log = (STABLE, LOG)
    if MODE == "patched":
        stable = "trunk" if STABLE == "trunk" else LATER
        log = LATER
        if PRODUCT == "ucat":
            log = f"06/06/2025 - version {LATER}"
    older = f"\n= {LOG} =\n* Changes\n" if MODE == "patched" else ""
    return f"=== {TITLE} ===\nStable tag: {stable}\n\n== Changelog ==\n\n= {log} =\n* Changes\n{older}"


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
        parts = urlsplit(self.path)
        path = parts.path
        if MODE == "catchall":
            return self._send(200, "<!DOCTYPE html><html><body><p>Home</p></body></html>")
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == f"/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(200, readme(), "text/plain")
        query = parse_qs(parts.query)
        if query.get("rest_route") == ["/wp/v2/pages"]:
            link = f"http://{self.headers.get('Host', 'localhost')}{PREFIX}/?page_id=4"
            return self._send(200, json.dumps([{"link": link}], separators=(",", ":")).replace("/", "\\/"), "application/json")
        if path == "/":
            body = "<p>Home</p>"
            if PRODUCT == "slm" and MODE not in ("other", "noshortcode") and query.get("page_id") == ["4"]:
                # WordPress slashes the quotes of REQUEST_URI before the plugin prints it.
                url = self.path.replace('"', '\\"')
                if MODE == "patched":
                    url = html.escape(self.path)
                body = f'<div class="elm-wrapper">\n  <button class="elm-button" data-href="http://localhost{url}" data-page="1">\n  </button>\n</div>'
            return self._send(200, f"<!DOCTYPE html><html><head><title>Home</title></head><body>{body}</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
