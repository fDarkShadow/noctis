#!/usr/bin/env python3
"""Semantic MediaWiki Special:FacetedSearch (CVE-2025-10354), under SMW_DIR (default the web root).

SMW_MODE=vuln     q is written raw into the search field
SMW_MODE=patched  q is escaped, as from 5.0.2
SMW_MODE=plain    a MediaWiki without Semantic MediaWiki
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SMW_MODE", "patched")
DIR = os.environ.get("SMW_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        args = parse_qs(url.query)
        if url.path != DIR + "/index.php" or args.get("title") != ["Special:FacetedSearch"]:
            return self._send(404, "<!DOCTYPE html><html><body>Not found</body></html>")
        q = args.get("q", [""])[0]
        if MODE == "plain":
            return self._send(404, f"<!DOCTYPE html><html><body>No such special page</body></html>")
        if MODE != "vuln":
            q = html.escape(q)
        return self._send(200, (
            "<!DOCTYPE html>\n<html><head><title>Faceted search - Lab</title></head><body>"
            '<div class="input-group-input"><input type="search" name="q" id="q" value="' + q +
            '" class="smw-factedsearch-search-input search-input" placeholder="Search..."></div></body></html>'))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
