#!/usr/bin/env python3
"""Joomla + Phoca Cart mock, CVE-2026-74251.

PHOCA_MODE: vuln (6.1.6, database error shown) | hidden (6.1.6, error page without the message) |
  version (6.1.6 manifest, items page unavailable) | patched (6.1.7, values escaped) |
  catchall500 (every items request fails) | other (no Phoca Cart).
PHOCA_DIR: Joomla URL prefix.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PHOCA_MODE", "patched")
DIR = os.environ.get("PHOCA_DIR", "")
VERSION = "6.1.7" if MODE in ("patched", "catchall500") else "6.1.6"
MANIFEST = ('<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" method="upgrade">\n'
            '\t<name>com_phocacart</name>\n\t<version>%s</version>\n</extension>\n') % VERSION


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other" or not url.path.startswith(DIR + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(DIR):]
        if path == "/administrator/components/com_phocacart/phocacart.xml":
            return self._send(200, MANIFEST, "application/xml")
        query = parse_qs(url.query)
        if path != "/index.php" or query.get("option") != ["com_phocacart"] or MODE == "version":
            return self._send(404, "<title>Error: 404</title>")
        if MODE == "catchall500":
            return self._send(500, "<title>Error: 500</title>")
        value = query.get("a[noctis]", [""])[0]
        if MODE in ("vuln", "hidden") and (value.count("'") % 2 or "'\"" in value):
            if MODE == "hidden":
                return self._send(500, "<title>Error: 500</title>")
            near = html.escape(value[value.index("'") + 1:], quote=True).replace("'", "&#039;")
            return self._send(500, "<title>Error: 1064</title>You have an error in your SQL syntax; check the manual "
                              "that corresponds to your MariaDB server version for the right syntax to use near "
                              "&#039;%s&#039;)) GROUP BY at2.product_id' at line 1" % near)
        return self._send(200, "<title>Items</title><div id=\"ph-pc-items-box\"></div>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
