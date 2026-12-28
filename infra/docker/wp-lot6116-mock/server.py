#!/usr/bin/env python3
"""WordPress mock for lot 6116: Custom WP Store Locator readme.txt, REST page search and a store list page."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
# "": the plugin with a public store list page; "noform": no location published, so the list page shows no form;
# "escaped": the affected release is announced but the form escapes the value; "other": another plugin at this path;
# "catchall": one page for every path, echoing the raw request; "rootform": the store list is the home page;
# "oldtitle": releases up to 1.3 (title without "WP", stale Stable tag, no public list page)
VARIANT = os.environ.get("MOCK_VARIANT", "")
PAGE = "/stores/"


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
        query = parse_qs(url.query, keep_blank_values=True)
        if VARIANT == "catchall":
            return self._send(200, "<html><body><form class=\"csl-search-form\">%s</form></body></html>"
                              % html.escape(self.path))
        if url.path == "/wp-content/plugins/custom-store-locator/readme.txt":
            name = "Some Other Plugin" if VARIANT == "other" else "Custom WP Store Locator"
            version = "1.4.7" if VULN_MODE else "1.4.8"
            if VARIANT == "oldtitle":
                name, version = "Custom Store Locator", "1.3" if VULN_MODE else "1.4.8"
                return self._send(200, "=== %s ===\nStable tag: 1.0.0\n\n== Changelog ==\n\n= %s =\n* Release\n"
                                  % (name, version), "text/plain")
            return self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release\n"
                              % (name, version, version), "text/plain")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            pages = []
            if VARIANT not in ("rootform", "oldtitle") and query.get("search") == ["csl-store-list"]:
                link = "http://%s%s" % (self.headers.get("Host", "localhost"), PAGE)
                pages = [{"link": link}]
            # WordPress escapes the slashes in its JSON
            return self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if url.path == PAGE or (url.path == "/" and VARIANT == "rootform"):
            if VARIANT in ("noform", "oldtitle"):
                return self._send(200, "<html><body><div class=\"entry-content\"></div></body></html>")
            # WordPress adds slashes to $_GET
            value = query.get("userAddress", [""])[0].replace('"', '\\"')
            if not VULN_MODE or VARIANT == "escaped":
                value = html.escape(value)
            return self._send(200, '<form class="csl-search-form" action="#" method="get">\n'
                                   '<input name="userAddress" id="userAddress" type="text" value="%s" />\n</form>' % value)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
