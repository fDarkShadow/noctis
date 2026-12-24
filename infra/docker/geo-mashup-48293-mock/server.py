#!/usr/bin/env python3
"""Geo Mashup readme and map object query (CVE-2025-48293).

GM_MODE:     vuln (1.13.16) | patched (1.13.17)
GM_PREFIX:   WordPress sub-directory, e.g. /wordpress
GM_BLOCK:    "1" = the map query is filtered (version fallback)
GM_OTHER:    "1" = another plugin's readme
GM_CATCHALL: "1" = the map query answers OPML whatever the template
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("GM_MODE", "patched") == "vuln"
PREFIX = os.environ.get("GM_PREFIX", "")
VERSION = "1.13.16" if VULN else "1.13.17"
NAME = "Other Plugin" if os.environ.get("GM_OTHER") else "Geo Mashup"
README = "=== %s ===\nContributors: cyberhobo\nStable tag: %s\n" % (NAME, VERSION)
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links</title></head>\n<body></body>\n</opml>\n'
INFO = '<div class="locationinfo post-location-info"></div>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + "/wp-content/plugins/geo-mashup/readme.txt":
            return self._send(200, README, "text/plain")
        query = parse_qs(url.query)
        if url.path == PREFIX + "/" and query.get("geo_mashup_content") == ["geo-query"]:
            if os.environ.get("GM_BLOCK"):
                return self._send(403, "Forbidden")
            template = query.get("template", [""])[0]
            if os.environ.get("GM_CATCHALL") or (VULN and template == "../../../../wp-links-opml"):
                return self._send(200, OPML, "text/xml")
            return self._send(200, INFO)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
