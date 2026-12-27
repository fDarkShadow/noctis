#!/usr/bin/env python3
"""WordPress mock for CVE-2024-13100, -13112, -13114 and -13218 (LOT_PRODUCT picks the plugin)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT5235_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# "other": another plugin's readme; "version_only": no public media search page; "assets": no readme, only
# the plugin's own script on the home page; "libs": no readme, only a bundled library;
# "echo": every page repeats the request, outside the vulnerable place
VARIANT = os.environ.get("LOT_VARIANT", "")

PLUGINS = {
    # product: (slug, readme title, vulnerable, fixed)
    "opsi": ("woo-ups-pickup", "OPSI Israel Domestic Shipments", "2.6.5", "2.6.6"),
    "portfolio": ("wp-projects-portfolio", "WP Projects Portfolio with Client Testimonials", "3.0", "3.1"),
    "fasttube": ("fast-tube", "Fast Tube", "2.3.1", "2.4"),
    "mediatagger": ("wp-mediatagger", "WP MediaTagger", "4.1.1", "4.2"),
}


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

    def do_GET(self):
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, title, vuln, fixed = PLUGINS[PRODUCT]
        version = vuln if VULN else fixed
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "echo":
            return self._send(200, f"<html><body><p><strong>{''.join(v[0] for v in query.values())}</strong></p></body></html>")
        if url.path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT not in ("assets", "libs"):
            if VARIANT == "other":
                title, version = "Some Other Plugin", "1.0"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\nDescription.\n", "text/plain")
        if PRODUCT != "mediatagger" or VARIANT == "other":
            return self._send(404, "Not found")
        public = VARIANT not in ("version_only", "assets", "libs")
        if url.path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            pages = []
            if public:
                pages.append({"link": "http://mock.example/?page_id=4",
                              "content": {"rendered": '<form name="mdtg_seachform" method="post">'}})
            return self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if url.path == "/" and query.get("page_id") == ["4"] and public:
            tags = query.get("tags", [""])[0].replace('"', '\\"')
            if not VULN:
                tags = html.escape(tags, quote=True)
            return self._send(200, '<html><body><form name="mdtg_seachform" method="post"></form>'
                                   f"<p><em>None of the selected tag(s) match existing tags.</em> : <strong>{tags}</strong></p></body></html>")
        if url.path == "/":
            asset = (f"/wp-content/plugins/{slug}/lib/jquery.min.js?ver=1.0.1" if VARIANT == "libs"
                     else f"/wp-content/plugins/{slug}/mediatagger.js?ver={version}")
            return self._send(200, f'<html><head><script src="{asset}"></script></head></html>')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
