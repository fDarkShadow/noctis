#!/usr/bin/env python3
"""WordPress site with the SimpleMap Store Locator search form (CVE-2024-22282).

SIMPLEMAP_MODE  vuln: location_search_limit is printed unescaped; patched: escaped.
SIMPLEMAP_FORM  page (default): a store page linked from the home page; widget: the sidebar
                widget on the home page; none: no form anywhere.
SIMPLEMAP_README version served in the plugin readme.txt; empty (default) answers 404.
SIMPLEMAP_ASSETS "all": the plugin stylesheet is on every page and the home page links nine
                other pages before the store page (the plugin default, map_pages = 0).
SIMPLEMAP_ECHO  "other": no SimpleMap markup, a search page that echoes the value raw.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SIMPLEMAP_MODE", "patched") == "vuln"
FORM = os.environ.get("SIMPLEMAP_FORM", "page")
README = os.environ.get("SIMPLEMAP_README", "")
OTHER = os.environ.get("SIMPLEMAP_ECHO", "") == "other"
SITEWIDE = os.environ.get("SIMPLEMAP_ASSETS", "") == "all"
CSS = '<link rel="stylesheet" href="/wp-content/plugins/simplemap/inc/styles/light.css?ver=6.1.1">'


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
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/simplemap/readme.txt" and README:
            return self._send(200, f"=== SimpleMap Store Locator ===\n\nStable tag: {README}\n", "text/plain")
        if SITEWIDE and url.path == "/" and query.get("page_id", ["4"])[0] in map(str, range(10, 19)):
            return self._send(200, f"<html><head>{CSS}</head><body>News</body></html>")
        if url.path != "/" or query.get("page_id", ["4"])[0] != "4":
            return self._send(404, "Not found")
        # WordPress adds slashes to request values.
        value = query.get("location_search_limit", ["20"])[0].replace("\\", "\\\\").replace("'", "\\'")
        if not VULN:
            value = html.escape(value)
        if OTHER:
            return self._send(200, f"<html><body><input id='limit' value='{value}'></body></html>")
        on_store_page = "page_id" in query
        body = "<html><head>"
        if FORM != "none" and (SITEWIDE or on_store_page or FORM == "widget"):
            body += CSS
        body += "</head><body>"
        if SITEWIDE:
            body += "".join(f'<a href="/?page_id={i}">News</a>' for i in range(10, 19))
        body += '<a href="/?page_id=4">Stores</a>'
        if FORM == "page" and on_store_page:
            body += f"<input type='hidden' id='location_search_limit' value='{value}' />"
        if FORM == "widget":
            body += ("<input type='hidden' name='location_search_widget_limit' "
                     f"id='location_search_widget_limit' value='{value}' />")
        return self._send(200, body + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
