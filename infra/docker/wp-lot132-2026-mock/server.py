#!/usr/bin/env python3
"""WordPress mock for Church Admin, RealPress, SMEPay, Everest Backup and WooCommerce Appointments.

LOT132_PRODUCT: church | realpress | smepay | everest | appointments
LOT132_MODE: vuln | patched
LOT132_VARIANT: "" | list (Church Admin "sermons" list) | version (probe endpoint absent) | asset (no readme) | other (unrelated catch-all server)
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT132_PRODUCT", "church")
VULN = os.environ.get("LOT132_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT132_VARIANT", "")

PLUGINS = {
    "church": ("church-admin", "Church Admin", "5.1.1", "5.1.2"),
    "realpress": ("realpress", "RealPress - Real Estate Plugin", "1.1.4", "1.1.5"),
    "smepay": ("smepay-for-woocommerce", "SMEPay: UPI Gateway for WooCommerce", "1.0.7", "1.0.8"),
    "everest": ("everest-backup", "Everest Backup - WordPress Cloud Backup", "2.3.12", "2.3.13"),
    "appointments": ("woocommerce-appointments", "WooCommerce Appointments", "5.3.8", "5.5.7"),
}
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PLUGINS[PRODUCT]
VERSION = VULN_VERSION if VULN else FIXED_VERSION
PROBES = VARIANT not in ("version", "asset", "other")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if not isinstance(body, str):
            body, ct = json.dumps(body, separators=(",", ":")), "application/json"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path = url.path
        if path.startswith("/wp-json/"):
            path = path[len("/wp-json"):]
        elif "rest_route" in query:
            path = query["rest_route"][0]
        else:
            return None, url.path, query
        return path, url.path, query

    def do_GET(self):
        if VARIANT == "other":
            # Unrelated server that echoes every request and answers 200 everywhere.
            self._send(200, "<html><title>Portal</title><body>" + self.path + "</body></html>")
            return
        route, path, query = self._route()
        if path == f"/wp-content/plugins/{SLUG}/readme.txt" and VARIANT != "asset":
            self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n", "text/plain")
        elif path == "/" and route is None and PRODUCT == "appointments":
            self._send(200, '<html><head><meta name="generator" content="WordPress 6.8.2" /><link href="/wp-content/plugins/'
                            f'woocommerce-appointments/assets/css/frontend.css?ver={VERSION}"></head></html>')
        elif PROBES and PRODUCT == "church" and route == "/wp/v2/pages":
            speaker = query.get("speaker", [""])[0]
            listing = "No sermons found"
            # podcast player: 22 columns; "sermons" list: joined with the series table, 28 columns
            extra = 25 if VARIANT == "list" else 19
            if VULN and re.search(r'" UNION SELECT 1,CONCAT\(0x4E4F43544953,1337\*3\),3(,\d+){%d} #$' % extra, speaker):
                listing = "<h3>NOCTIS4011</h3>"
            css = "church-admin-podcast-links-container" if VARIANT == "list" else "church-admin-sermons"
            self._send(200, [{"content": {"rendered": f'<div class="{css}">{listing}</div>'}}])
        elif PROBES and PRODUCT == "realpress" and route == "/realpress/v1/properties":
            m = re.search(r"SLEEP\((\d)\)", query.get("author_id", [""])[0])
            if VULN and m:
                time.sleep(int(m.group(1)))
            self._send(200, {"status": "success", "msg": "No property found.", "data": []})
        else:
            self._send(404, {"code": "rest_no_route", "message": "No route was found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        route, _, _ = self._route()
        if VARIANT == "other":
            self._send(200, "<html><body>Missing required fields Invalid ref_id</body></html>")
        elif PROBES and PRODUCT == "smepay" and route == "/smepay/v1/webhook":
            if not VULN:
                self._send(401, {"code": "smepay_signature", "message": "Invalid signature"})
                return
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                body = {}
            if not body.get("ref_id") or not body.get("status"):
                self._send(400, {"error": "Missing required fields"})
            else:
                self._send(400, {"error": "Invalid ref_id"})
        else:
            self._send(404, {"code": "rest_no_route", "message": "No route was found"})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
