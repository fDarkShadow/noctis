#!/usr/bin/env python3
"""Mock of Joomla + VirtueMart (CVE-2026-133335): component manifest and the site controller fallback.

VM_MODE: vuln (4.8.7, includes the requested file), patched (4.8.8, controller name refused),
hidden (4.8.7 that refuses the inclusion: only the manifest tells). VM_PREFIX: Joomla sub-directory.
VM_VARIANT: catchall (every page carries the PHP error), other (no VirtueMart)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VM_MODE", "patched")
PREFIX = os.environ.get("VM_PREFIX", "")
VARIANT = os.environ.get("VM_VARIANT", "")
ERROR = ('<!DOCTYPE html><title>Error: 500</title><blockquote><span class="badge bg-secondary">0</span> '
         'Using $this when not in object context</blockquote>')
HOME = "<!DOCTYPE html><title>Welcome</title><p>Shop</p>"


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
        if VARIANT == "catchall":
            return self._send(500, ERROR)
        if VARIANT == "other":
            return self._send(200, HOME) if url.path == "/" else self._send(404, "Not found")
        if url.path == PREFIX + "/administrator/components/com_virtuemart/virtuemart.xml":
            version = "4.8.8" if MODE == "patched" else "4.8.7"
            return self._send(200, '<?xml version="1.0"?>\n<extension type="component">\n  <name>VIRTUEMART</name>\n'
                              '  <element>com_virtuemart</element>\n  <version status="MINOR">%s</version>\n'
                              '</extension>\n' % version, "application/xml")
        query = parse_qs(url.query)
        if url.path == PREFIX + "/index.php" and query.get("option") == ["com_virtuemart"]:
            controller = query.get("controller", [""])[0]
            if MODE == "vuln" and controller == "../views/category/tmpl/default":
                return self._send(500, ERROR)
            return self._send(200, HOME)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
