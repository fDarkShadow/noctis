#!/usr/bin/env python3
"""WordPress mock for five reflected XSS tests: four version pages and the RVCFDI admin-ajax reflection.

MOCK_MODE: vuln, patched (fixed versions, order number escaped) or other (unrelated products under the same paths).
RVCFDI_NO_ACCOUNT=1: the plugin has no issuer account, so the order number is never echoed.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
NO_ACCOUNT = os.environ.get("RVCFDI_NO_ACCOUNT") == "1"
P = "/wp-content/plugins/"


def readme(name, version):
    return f"=== {name} ===\r\nContributors: mock\r\nStable tag: {version}\r\n\r\nReadme.\r\n"


def rvcfdi(version):
    return ("=== RVCFDI para Woocommerce ===\r\nStable tag: trunk\r\n\r\n== Changelog ==\r\n"
            f"{version} Mejoras internas en la emision de CFDI.\r\n8.0.0 Version anterior.\r\n")


def style(author, version):
    return f"/*\nTheme Name: Diamond\nAuthor: {author}\nVersion: {version}\nText Domain: diamond\n*/\n"


def pages():
    if MODE == "other":
        names = ["timeline-event-history", "visitor-maps-extended-referer-field",
                 "templates-and-addons-for-wpbakery-page-builder"]
        out = {P + n + "/readme.txt": readme("Another Plugin", "1.0.0") for n in names}
        out[P + "rvcfdi-para-woocommerce/README.txt"] = "=== Another Plugin ===\n== Changelog ==\n1.0.0 x\n"
        out["/wp-content/themes/diamond/style.css"] = style("eightpixeldesign", "1.2.1")
        return out
    fixed = MODE != "vuln"
    return {
        P + "timeline-event-history/readme.txt": readme("Timeline Event History", "3.3" if fixed else "3.2"),
        P + "visitor-maps-extended-referer-field/readme.txt":
            readme("Visitor Maps Extended Referer Field", "1.2.7" if fixed else "1.2.6"),
        P + "templates-and-addons-for-wpbakery-page-builder/readme.txt":
            readme("Business Template Blocks for WPBakery (Visual Composer) Page Builder", "1.3.3" if fixed else "1.3.2"),
        P + "rvcfdi-para-woocommerce/README.txt": rvcfdi("8.2.0" if fixed else "8.1.9"),
        "/wp-content/themes/diamond/style.css": style("GT3themes", "2.4.9" if fixed else "2.4.8"),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        body = pages().get(self.path.split("?")[0])
        if body is None:
            self._send(404, "Not found")
        else:
            self._send(200, body)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if (MODE == "other" or self.path != "/wp-admin/admin-ajax.php"
                or form.get("action") != ["realvirtual_woocommerce_desasignardepedido"]):
            self._send(400, "0", "text/html; charset=UTF-8")
            return
        order = form.get("NO_ORDEN", [""])[0]
        if NO_ACCOUNT:
            message = "El RFC del Emisor tiene un formato inv\\u00e1lido."
        else:
            if MODE != "vuln":
                order = html.escape(order)
            message = f"El pedido <b>{order}<\\/b> no es v\\u00e1lido y no existe en WooCommerce."
        self._send(200, '{\n    "success": false,\n    "message": "' + message + '"\n}', "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
