#!/usr/bin/env python3
"""Shared mock of the lot 5152 WordPress plugins. LOT5152_MODE=vuln behaves like the affected releases, anything else
like the fixed ones. LOT5152_VARIANT: other = another plugin's readme; catchall = every POST answers an empty 200;
open = no protected entry;
pages = only a page is protected."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5152_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT5152_VARIANT", "")

# slug: (readme title, contributor, affected Stable tag, fixed Stable tag)
PLUGINS = {
    "woocommerce-product-sort-and-display": ("Product Sort and Display for WooCommerce", "a3rev", "2.4.1", "2.4.2"),
    "antihacker": ("Disable Json API, Login Lockdown, XMLRPC, Pingback, Stop User Enumeration Anti Hacker Scan",
                   "sminozzi", "4.51", "4.52"),
    "wpvivid-backuprestore": ("Migration, Backup, Staging - WPvivid Backup and Migration Plugin", "wpvivid",
                              "0.9.68", "0.9.69"),
    "vk-all-in-one-expansion-unit": ("Plugin Name", "vektor-inc,kurudrive", "9.95.0.1", "9.96.0.0"),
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
        url = urlsplit(self.path)
        for slug, (title, contributor, old, new) in PLUGINS.items():
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                if VARIANT == "other":
                    title, contributor = "Another Plugin", "someone"
                stable = old if VULN else new
                changelog = ""
                if slug == "vk-all-in-one-expansion-unit":
                    # the fixed release ships a readme whose Stable tag was not bumped
                    stable = old
                    changelog = "== Changelog ==\r\n\r\n= %s =\r\n" % ("9.95.0" if VULN else "9.96.0")
                return self._send(200, "=== %s ===\r\nContributors: %s\r\nStable tag: %s\r\n%s"
                                  % (title, contributor, stable, changelog), "text/plain")
        query = parse_qs(url.query)
        if url.path == "/" and query.get("rest_route") == ["/wp/v2/posts"]:
            protected = VARIANT not in ("open", "pages")
            return self._send(200, json.dumps([{"id": 4, "content": {"rendered": "" if protected else "<p>x</p>",
                                                                    "protected": protected}}],
                                              separators=(",", ":")), "application/json")
        if url.path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            if VARIANT == "pages":
                return self._send(200, '[{"id":7,"content":{"rendered":"","protected":true}}]', "application/json")
            return self._send(200, "[]", "application/json")
        if url.path == "/" and (query.get("p") == ["4"] and VARIANT != "pages" or query.get("page_id") == ["7"]):
            desc = "SECRETEXCERPT charlie" if VULN else "This article is protected by a password."
            return self._send(200, '<html><head><!-- [ VK All in One Expansion Unit OGP ] -->'
                              '<meta property="og:description" content="%s" />'
                              '<!-- [ / VK All in One Expansion Unit OGP ] --></head><body>'
                              '<form class="post-password-form" method="post"></form></body></html>' % desc)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        action = parse_qs(body).get("action", [""])[0]
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if VARIANT == "catchall":
            return self._send(200, "")
        if action == "antihacker_add_whitelist":
            return self._send(200, "" if VULN else "0")
        if action == "wpvivid_get_restore_progress":
            if VULN:
                return self._send(200, '{"result":"failed","error":"The restore file not found. '
                                       'Please verify the file exists."}')
            return self._send(403, "-1")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
