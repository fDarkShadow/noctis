#!/usr/bin/env python3
"""OpenCATS, MStore API, Balbooa Forms, Download From Files and TMD Vendor System stand-ins (lot 654).

LOT654_MODE: vuln | patched | php8 (Download From Files answers 500, readme only)
| old096 (OpenCATS 0.9.6 with its original feed template)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT654_MODE", "patched")
VULN = MODE in ("vuln", "php8")


def readme(name, version):
    return f"=== {name} ===\nContributors: noctis\nStable tag: {version}\n\n== Description ==\nMock.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        path = url.path
        if path == "/index.php" and q.get("m") == "login":
            # The fixed 0.9.7 release still prints 0.9.6 (mode fixed097).
            version = "0.9.4 Countach" if MODE in ("vuln", "php8") else "0.9.6"
            self._send(200, "<title>opencats - Login</title><body><!-- CATS_LOGIN -->"
                            f"<span>Version {version}</span></body>")
        elif path == "/modules/xml/xml_templates/indeed.xtpl":
            publisher = "CATS" if MODE == "old096" else "OPENCATS"
            self._send(200, f"<source><publisher>{publisher} Applicant Tracking System</publisher></source>", "text/plain")
        elif path == "/" and q.get("rest_route") == "/api/flutter_woo":
            route = "config_file" if VULN else "config-file"
            self._send(200, '{"namespace":"api\\/flutter_woo","routes":{"\\/api\\/flutter_woo\\/%s":{}}}' % route,
                       "application/json")
        elif path == "/administrator/components/com_baforms/baforms.xml":
            version = "2.0.6" if VULN else "2.0.7"
            self._send(200, '<?xml version="1.0"?><extension type="component"><name>baforms</name>'
                            f"<version>{version}</version></extension>", "application/xml")
        elif path == "/wp-content/plugins/download-from-files/readme.txt" and VULN:
            self._send(200, readme("Download from files", "1.48"), "text/plain")
        elif path == "/wp-admin/admin-ajax.php" and q.get("action") == "download_from_files_617_fileupload":
            if MODE == "vuln":
                self._send(200, '{"status":1,"message":"Sikeres a f\\u00e1jl(ok) m\\u00e1sol\\u00e1sa."}')
            elif MODE == "php8":
                self._send(500, "There has been a critical error on this website.")
            else:
                self._send(400, "0")
        elif path == "/index.php" and q.get("route") == "common/home":
            self._send(200, '<a href="index.php?route=product/product&amp;product_id=43">MacBook</a>')
        elif path == "/index.php" and q.get("route") == "vendor/allseller":
            self._send(200, '<a href="index.php?route=common/home">Home</a>'
                            '<a href="index.php?route=vendor/allseller">Sellers</a>')
        elif path == "/index.php" and q.get("route") == "product/product":
            self._product(q.get("product_id", ""))
        else:
            self._send(404, "Not found")

    def _product(self, value):
        match = re.match(r"(\d+)(?:' AND 1=([01])-- -)?$", value) if VULN else re.match(r"(\d+)", value)
        if not match:
            self._send(404, "<h1>Product not found!</h1>")
            return
        # Patched builds cast the id to an integer: the condition is ignored.
        if VULN and match.group(2) == "0":
            self._send(404, "<h1>Product not found!</h1>")
        else:
            self._send(200, "<h1>MacBook</h1><p>Product Code: Product 16</p>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
