#!/usr/bin/env python3
"""DyaPress mock: CVE-2025-30582 path-based file inclusion."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("DYAPRESS_MODE", "patched")

OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links for Lab</title>\n'
        '\t\t<dateCreated>Thu, 24 Dec 2026 14:00:00 GMT</dateCreated>\n'
        '\t\t<!-- generator="WordPress/6.8.3" -->\n\t</head>\n\t<body>\n</body>\n</opml>\n')

PLUGIN = "/wp-content/plugins/dyapress/"
README = "=== Plugin Name ===\nContributors: aytechnet\nTags: crm, erp, dolibarr\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    """Modes: vuln, vuln_blocked (affected version, plugin path not routed), patched (18.0.2.1, not routed),
    catchall (18.0.2.1, every path under the plugin answers the export), other."""

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if MODE == "other":
            return self._send(404, "Not found")
        if path == PLUGIN + "readme.txt":
            return self._send(200, README % ("18.0.2.1" if MODE in ("patched", "catchall") else "18.0.2.0"), "text/plain")
        if path.startswith(PLUGIN):
            rest = path[len(PLUGIN):].replace("__", ".")
            if MODE == "catchall" or (MODE == "vuln" and rest == "../../../wp-links-opml"):
                return self._send(200, OPML)
        return self._send(404, "<html><body>Page not found</body></html>")

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
