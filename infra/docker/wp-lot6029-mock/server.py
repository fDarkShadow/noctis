#!/usr/bin/env python3
# Five WordPress plugins: BVD Easy Gallery Manager, Stencies, Target Notifications,
# Wp advertising management and SyncFields.
# MOCK_PRODUCT: bvd | stencies | target | adv | syncfields.
# MOCK_VARIANT: "" | subdir (WordPress under /blog) | other (another plugin's readme) |
#               noreflect (probe not reachable, readme only) | echo (catch-all that echoes the request).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

VULN = os.environ.get("WP_MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "bvd")
VARIANT = os.environ.get("MOCK_VARIANT", "")

# slug, title line, affected release, later release
PLUGINS = {
    "bvd": ("bvd-easy-gallery-manager", "BVD Easy Gallery Manager", "1.0.7", "1.0.8"),
    "stencies": ("stencies", "Stencies", "0.60", "0.61"),
    "target": ("target-notifications", "Target Notifications", "1.1.1", "1.1.2"),
    "adv": ("advertising-management", "Wp advertising management", "1.0.3", "1.0.4"),
    "syncfields": ("syncfields", "SyncFields", "2.1", "2.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        slug, title, old, new = PLUGINS[PRODUCT]
        base = "/blog" if VARIANT == "subdir" else ""
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == f"{base}/wp-content/plugins/{slug}/readme.txt":
            version = old if VULN else new
            if VARIANT == "other":
                title = "Another Plugin"
            if PRODUCT == "adv":
                log = "= 1.0.0 =\n* First.\n\n" + f"= {version} =\n* Fixes.\n"
                return self._send(200, f"=== {title} ===\r\nStable tag: truk\r\n\r\n== Changelog ==\r\n\r\n" + log)
            if PRODUCT == "syncfields":
                old_log = "== Changelog ==\n- Version 2.1: Compatibility.\n- Version 2.0: Compatibility.\n"
                if VULN:
                    return self._send(200, f"=== {title} ===\nStable tag: trunk\n\n" + old_log)
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n" + old_log)
            return self._send(200, f"\ufeff=== {title} ===\nContributors: mock\nStable tag: {version}\n")
        if VARIANT == "echo":
            return self._send(200, f"<title>{title} -</title> you asked for {unquote(self.path)}", "text/html")
        if VARIANT in ("noreflect", "other"):
            return self._send(404, "Not found")
        if PRODUCT == "bvd" and url.path == f"{base}/wp-admin/admin-ajax.php":
            if query.get("action") != ["adminUpdateGallery"]:
                return self._send(400, "0", "text/html; charset=UTF-8")
            value = query.get("galleryIDs", [""])[0]
            value = value.split("]", 1)[1] if "]" in value else ""
            if not VULN:
                value = html.escape(value)
            reply = '"' + value + '\\"]<div style=\\"clear:both\\"><\\/div>"'
            return self._send(200, reply, "text/html; charset=UTF-8")
        if PRODUCT == "stencies" and url.path == f"{base}/wp-content/plugins/stencies/stencies_post_style.php":
            site = query.get("site", [""])[0][7:]
            if not VULN:
                site = html.escape(site)
            page = ('<html><head><title>Stencies -  Stencils for posts and pages</title></head><body>'
                    '<ul id="cats"><li><a href=\\"?slug=/author/' + site + '" >Your own stencies</a></li></ul></body></html>')
            return self._send(200, page, "text/html; charset=UTF-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
