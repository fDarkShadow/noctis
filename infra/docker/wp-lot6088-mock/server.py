#!/usr/bin/env python3
"""Infugrator (CVE-2025-23735) and Form To JSON (CVE-2025-23736) reflected XSS.

LOT6088_PLUGIN=inf or ftj serves that plugin; "echo" is an unrelated server that prints every parameter
back unescaped, which no feed may report. LOT6088_MODE: vuln prints the parameter raw and announces the
affected release; patched escapes it and announces a later one; escaped escapes it but still announces
the affected release; noprobe has no probed page;
later has no probed page and announces a later release. LOT6088_PREFIX installs WordPress in a subdirectory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT6088_MODE", "patched")
PLUGIN = os.environ.get("LOT6088_PLUGIN", "")
PREFIX = os.environ.get("LOT6088_PREFIX", "")
SAMPLE = ("/wp-content/plugins/infugrator/vendors/lib/Infusionsoft/tests/"
          "notAuto_test_DataService_query_getContactsDateRange.php")
READMES = {
    "inf": ("/wp-content/plugins/infugrator/readme.txt",
            "=== Infugrator - Infusionsoft + Wordpress ===", "1.0.3", "1.0.4"),
    "ftj": ("/wp-content/plugins/form-to-json/readme.txt", "=== Form To JSON ===", "1.0", "1.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        out = (lambda v: v) if MODE == "vuln" else (lambda v: html.escape(v, quote=True))
        readme = READMES.get(PLUGIN)
        probe = MODE not in ("noprobe", "later")
        path = url.path[len(PREFIX):] if url.path.startswith(PREFIX + "/") else ""
        if readme and path == readme[0]:
            version = readme[3] if MODE in ("patched", "later") else readme[2]
            self._send(200, f"{readme[1]}\nContributors: x\nStable tag: {version}\n", "text/plain")
        elif PLUGIN == "inf" and probe and path == SAMPLE:
            self._send(200, '<html><body><form>\n    Field to filter by: <input type="text" name="dateField" value="'
                       + out(q.get("dateField", "DateCreated")) + '"> </br>\n</form></body></html>')
        elif PLUGIN == "ftj" and probe and path == "/" and q.get("action") == "display_winners":
            self._send(200, out(q.get("jsoncallback", "")) + '({"current_week":"week1","winners":[]})')
        elif PLUGIN == "echo":
            self._send(200, "<html><body>" + " ".join(q.values()) + "</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
