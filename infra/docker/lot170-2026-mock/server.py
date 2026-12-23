#!/usr/bin/env python3
"""Mock for the CVE-2026 lot 170 feeds. LOT170_PRODUCT picks the product, LOT170_MODE is vuln or patched,
LOT170_VARIANT selects a special case: version (no active proof), other (unrelated server), catchall."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT170_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT170_PRODUCT", "")
VARIANT = os.environ.get("LOT170_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
THEME = "design-scuole-wordpress-theme"


def sleep_of(value):
    m = re.search(r"SLEEP\((\d+)\)", value or "")
    return int(m.group(1)) if m else 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, path, query, form):
        if PRODUCT == "design":
            return self._design(path, query)
        if PRODUCT == "j2store":
            return self._j2store(path, query)
        if PRODUCT == "ni":
            return self._ni(path, form)
        if PRODUCT == "iolink":
            return self._iolink(path)
        return self._send(404, "Not found")

    def _design(self, path, query):
        if query.get("action") == ["reservedfilecheck"]:
            if VARIANT == "catchall":
                return self._send(200, PASSWD, "text/plain")
            name = query.get("file", [""])[0]
            if VULN and VARIANT != "version" and name.endswith("/etc/passwd"):
                return self._send(200, PASSWD, "text/plain")
            if VULN and VARIANT != "version":
                return self._send(200, "<html><body>home</body></html>")
            return self._send(404, "")
        if path == "/":
            return self._send(200, f'<link rel="stylesheet" href="/wp-content/themes/{THEME}/style.css?ver=6.8">')
        if path == f"/wp-content/themes/{THEME}/style.css":
            version = "2.18.1" if VULN else "2.18.2"
            return self._send(200, f"/*!\nTheme Name: Design Scuole Italia\nVersion: {version}\n*/\n", "text/css")
        return self._send(404, "Not found")

    def _j2store(self, path, query):
        if path == "/administrator/components/com_j2store/com_j2store.xml":
            version = "4.0.5" if VULN else "4.0.23"
            return self._send(200, f"<extension><name>J2Store</name><version>{version}</version></extension>", "text/xml")
        if path == "/index.php" and query.get("option") == ["com_j2store"]:
            if VULN and VARIANT != "version":
                # the real product list runs the filter three times per page
                time.sleep(3 * sleep_of(query.get("product_types[0]", [""])[0]))
            return self._send(200, '<link href="/media/j2store/css/j2store.css"><div class="j2store-product-list"></div>')
        return self._send(404, "Not found")

    def _ni(self, path, form):
        if path == "/wp-content/plugins/ni-woocommerce-sales-report/readme.txt":
            version = "4.1.0" if VULN else "4.2.0"
            return self._send(200, f"=== Ni WooCommerce Sales Report ===\nStable tag: {version}\n", "text/plain")
        if path == "/wp-admin/admin-post.php" and self.command == "POST" and "btn_print" in form:
            if not VULN:
                return self._send(500, "<title>WordPress &rsaquo; Error</title>You do not have permission to view this report.")
            if VARIANT != "version":
                # the real print view runs the query twice
                time.sleep(2 * sleep_of(form.get("sort", [""])[0]))
                return self._send(200, '<title>Print</title><div class="container-fluid" id="niwoosalesreport"></div>')
            return self._send(200, "")
        return self._send(404, "Not found")

    def _iolink(self, path):
        if path in ("/index.php/software", "/software"):
            version = "1.7.3" if VULN else "1.7.4"
            return self._send(200, "<html><head><title>IO-Link Master: Software</title></head><body>"
                              "<table width=100%><tr><th colspan=99>Images<tr><td width=30%>U-Boot Bootloader<td> 1.36"
                              f"<tr><td width=30%>Application Base<td> {version}</table></body></html>")
        return self._send(404, "Not found")

    def _handle(self, form):
        url = urlsplit(self.path)
        if VARIANT == "other":
            return self._send(200, "<html><title>Welcome</title><body>It works</body></html>")
        return self._page(url.path, parse_qs(url.query), form)

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(parse_qs(self.rfile.read(length).decode("latin-1")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
