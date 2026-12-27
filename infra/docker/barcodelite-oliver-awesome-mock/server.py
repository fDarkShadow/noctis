#!/usr/bin/env python3
"""Mock for CVE-2024-32589, 33567, 13513, 12315, 12330 and 13567 (five WordPress plugins).

BOA_MODE: vuln, patched, other (plain WordPress), catchall (every probe answers positively
whatever it asks, no Barcode Scanner readme), activeonly (vulnerable behaviour, no readme) or refuseonly (fixed behaviour, no readme).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BOA_MODE", "patched")
P = "/wp-content/plugins/"
BARCODE = P + "barcode-scanner-lite-pos-to-manage-products-inventory-and-orders/readme.txt"
EMPTY = '{"users":[],"usersErrors":[],"createNew":true,"settings_updated_timestamp":""}'
REFUSED = '{"redirect":0,"data":{"rout":"usersFind"},"f":1,"usbs":{}}'
WRONG_DATA = '{"error":"Wrong data","settings_updated_timestamp":""}'
VULN = MODE in ("vuln", "activeonly")


def readme(title, tag, changelog=""):
    return "=== %s ===\nContributors: lab\nStable tag: %s\n\n== Description ==\nLab.\n%s" % (title, tag, changelog)


def readmes():
    old = MODE == "vuln"
    return {
        BARCODE: readme("Barcode Scanner and Inventory manager. POS", "1.5.3" if old else "1.5.4"),
        P + "oliver-pos/readme.txt": readme(
            "Oliver POS - A WooCommerce Point of Sale (POS)", "trunk",
            "\n== Changelog ==\n\n= %s - 2025-01-31\n* Tweak\n" % ("2.4.2.3" if old else "2.4.2.4")),
        P + "wp-ultimate-exporter/Readme.txt": readme(
            "Export All Posts, Products, Orders, Refunds & Users", "2.9.3" if old else "2.10"),
        P + "wp-database-backup/readme.txt": readme(
            "WP Database Backup - Unlimited Database & Files Backup", "7.3" if old else "7.4"),
        P + "awesome-support/readme.txt": readme(
            "Awesome Support - WordPress HelpDesk & Support Plugin", "6.3.1" if old else "6.3.2"),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE not in ("other", "activeonly", "refuseonly") and path in readmes() and not (MODE == "catchall" and path == BARCODE):
            return self._send(200, readmes()[path], "text/plain")
        if MODE == "activeonly" and path == P + "oliver-pos/readme.txt":
            return self._send(200, readme("Oliver POS - A WooCommerce Point of Sale (POS)", "trunk"), "text/plain")
        if path.startswith(P + "oliver-pos/log/"):
            if MODE == "catchall" or (VULN and path.endswith("/log_20250115.txt")):
                return self._send(200, "lab log line\n", "text/plain")
        if path == "/wp-content/uploads/smack_uci_uploads/exports/" and VULN:
            return self._send(200, "<html><head><title>Index of /wp-content/uploads/smack_uci_uploads/exports</title>"
                                   "</head><body><a href=\"users.csv\">users.csv</a></body></html>")
        return self._send(404, "Not found")

    do_HEAD = do_GET

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        create = form.get("rout") == ["userCreate"]
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, WRONG_DATA if create else EMPTY)
        if MODE != "other" and url.path == "/wp-admin/admin-ajax.php" \
                and query.get("action") == ["barcodeScannerAction"]:
            token = (query.get("token") or [""])[0]
            if VULN and token in ("web", "usersFind"):
                return self._send(200, WRONG_DATA if create else EMPTY)
            return self._send(200, REFUSED)
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
