#!/usr/bin/env python3
"""Tiny Bootstrap Elements Light editor dialog mock (CVE-2025-9991).

TBE_MODE: vuln (language traversal includes wp-links-opml.php), patched (unknown language falls back to English),
buffered (vulnerable, translated title, no generator, PHP fatal as 500),
catchall (every URL answers the OPML document), other (WordPress without the plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TBE_MODE", "patched")
DIALOG = "/wp-content/plugins/tiny-bootstrap-elements-light/assets/bootstrap-btn.php"
PAGE = ('<!DOCTYPE html><html><head><link href="google-code-prettify/prettify.css" rel="stylesheet"></head>'
        '<body><span>Button style</span></body></html>')
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head>\n<title>\nLinks for Mock\t</title>\n<dateCreated>Thu, 24 Dec 2026 07:36:08 GMT</dateCreated>\n'
        '<!-- generator="WordPress/6.8.3" -->\n</head>\n<body>\n</body>\n</opml>\n')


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
        lang = parse_qs(url.query).get("language", [""])[0]
        if MODE == "catchall":
            self._send(200, OPML, "text/xml")
        elif MODE == "other" or url.path != DIALOG:
            self._send(404, "Not found")
        elif MODE == "buffered" and lang == "../../../../../wp-links-opml":
            fr = OPML.replace("Links for", "Liens pour").replace('<!-- generator="WordPress/6.8.3" -->\n', "")
            self._send(500, fr + "<p>There has been a critical error on this website.</p>", "text/xml")
        elif MODE == "vuln" and lang == "../../../../../wp-links-opml":
            self._send(200, OPML, "text/xml")
        else:
            self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
