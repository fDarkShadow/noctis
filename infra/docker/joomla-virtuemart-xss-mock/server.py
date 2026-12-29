#!/usr/bin/env python3
"""Mock of Joomla + VirtueMart (CVE-2025-55757): category search field and component manifest.

VMX_MODE: vuln (4.4.10, keyword echoed raw), patched (4.6.0, escaped), hidden (4.4.10 behind a filter:
only the manifest tells). VMX_PREFIX: Joomla sub-directory. VMX_VARIANT: echo (another application that
echoes the keyword raw), other (no VirtueMart)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("VMX_MODE", "patched")
PREFIX = os.environ.get("VMX_PREFIX", "")
VARIANT = os.environ.get("VMX_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        keyword = unquote(query.get("keyword", [""])[0])
        if VARIANT == "echo":
            return self._send(200, '<input name="keyword" value="%s">' % keyword)
        if VARIANT == "other":
            return self._send(404, "Not found")
        if url.path == PREFIX + "/administrator/components/com_virtuemart/virtuemart.xml":
            version = "4.6.0" if MODE == "patched" else "4.4.10"
            return self._send(200, '<?xml version="1.0"?>\n<extension type="component">\n  <name>VIRTUEMART</name>\n'
                              '  <element>com_virtuemart</element>\n  <version>%s</version>\n</extension>\n' % version,
                              "application/xml")
        if url.path == PREFIX + "/index.php" and query.get("option") == ["com_virtuemart"]:
            if MODE != "vuln":
                keyword = html.escape(keyword)
            return self._send(200, '<!DOCTYPE html><title>Shop</title><body class="com_virtuemart view-category">'
                              '<input name="keyword" class="form-control" type="text" size="40" value="%s" '
                              'placeholder="Search in shop" />' % keyword)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
