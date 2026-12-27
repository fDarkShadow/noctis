#!/usr/bin/env python3
"""WordPress with the Pago por Redsys plugin (CVE-2024-12467).

REDSYS_MODE  vuln     1.0.12, payments enabled: the payment page prints the description unescaped
             patched  1.0.14: the tags are stripped from the description
             disabled 1.0.12 with payments disabled: no payment page output, only the readme
             other    a site without the plugin
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("REDSYS_MODE", "patched")
VERSION = "1.0.14" if MODE == "patched" else "1.0.12"
README = "/wp-content/plugins/pago-redsys-tpv-grafreak/README.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            return self._send(200, "<html><body><p>Welcome</p></body></html>")
        if url.path == README:
            tag = "trunk" if MODE == "patched" else VERSION
            return self._send(200, "=== Pago por Redsys ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\nfix\n"
                              % (tag, "1.0.14" if MODE == "patched" else "1.0.9"), "text/plain")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            link = "http://%s/pagar/" % self.headers.get("Host", "localhost")
            return self._send(200, json.dumps([{"link": link}], separators=(",", ":")).replace("/", "\\/"), "application/json")
        if url.path == "/pagar/":
            if MODE == "disabled":
                return self._send(200, "<html><body>Plataforma deshabilitada</body></html>")
            if "Ds_SignatureVersion" not in query:
                return self._send(200, '<html><body><div class="plugin-form-tpv"></div></body></html>')
            raw = query.get("Ds_MerchantParameters", [""])[0]
            try:
                params = json.loads(base64.urlsafe_b64decode(raw))
                text = str(params.get("Ds_Response_Description", ""))
            except (ValueError, AttributeError):
                text = ""
            if MODE == "patched":
                text = re.sub(r"<[^>]*>", "", text)
            return self._send(200, '<html><body><p class="redsys_response_description">%s</p></body></html>' % text)
        if url.path == "/":
            return self._send(200, "<html><body><p>Shop</p></body></html>")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
