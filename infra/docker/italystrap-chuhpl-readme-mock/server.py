#!/usr/bin/env python3
"""Shared mock of the lot 5117 WordPress plugin readmes. LOT5117_MODE=vuln serves the last affected release,
anything else a later one. The layouts follow the real readme files: Shiptimize and Board Document Manager say
`Stable tag: trunk`, Ni CRM Lead has no Stable tag, so the changelog headings carry the version."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5117_MODE", "patched") == "vuln"


def readme(title, stable, headings, bom=""):
    lines = [bom + "=== %s ===" % title]
    if stable:
        lines.append("Stable tag: %s" % stable)
    lines += ["", "== Changelog ==", ""]
    for heading in headings:
        lines += ["= %s =" % heading, "* change", ""]
    return "\r\n".join(lines)


FILES = {
    "/wp-content/plugins/advanced-control-manager/readme.txt": readme(
        "Advanced Control Manager for WordPress by ItalyStrap", "2.16.0" if VULN else "2.16.1",
        ["2.16.0", "2.15.1"]),
    "/wp-content/plugins/shiptimize-for-woocommerce/readme.txt": readme(
        "Shiptimize for WooCommerce", "trunk " if VULN else "5.0.2",
        (["3.1.86 - 2024-18-04", "3.1.85 - 2024-10-04"] if VULN else ["5.0.2 - 2026-12-04"])
        + ["3.0.21 - 2019-01-20", "3.1.9 - 2020-10-23"]),
    "/wp-content/plugins/ni-woocommerce-product-editor/readme.txt": readme(
        "Ni WooCommerce Bulk Product Editor", "1.4.5" if VULN else "1.4.6",
        ["version 1.4.5 - 31-May-2024"], "\ufeff"),
    "/wp-content/plugins/ni-crm-lead/readme.txt": readme(
        "Ni CRM Lead", "",
        ([] if VULN else ["version 1.3.1 - 01-June-2024"])
        + ["version 1.3.0 - 11-May-2024", "version  1.2.1 -07-May-2019"]),
    "/wp-content/plugins/board-document-manager-from-chuhpl/README.txt": readme(
        "Board Document Manager from CHUHPL", "trunk",
        ([] if VULN else ["1.9.2"]) + ["1.9.1", "1.9", "1.8"]),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = FILES.get(urlsplit(self.path).path)
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/plain; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
