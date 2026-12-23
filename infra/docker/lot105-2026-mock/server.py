#!/usr/bin/env python3
"""WordPress (MapSVG, Realtyna WPL, FacturaONE) and Joomla (SP Page Builder) endpoints."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT105_MODE", "patched") == "vuln"
OTHER = os.environ.get("LOT105_OTHER") == "1"  # a site without any of these extensions
BLOCK = os.environ.get("LOT105_BLOCK") == "1"  # query-string probes filtered in front of the site
SPPB = os.environ.get("LOT105_SPPB") or ("6.7.0" if VULN else "6.8.0")
KEYS = ("U7hdbv673YhdjplzzX7wU7hdbv673YhdjplzzX7w", "Eft76bdh0o2uyhJkbG3T")
TOKEN = "cDBJS3Z6QmREODJYaHdTZjlDbFFUbXNBcWR2Smw5SnpPbkRtV09PT2FrL3pxRmVZU0FIUDlkaCthZGdHdGpCeA=="

READMES = {
    "/wp-content/plugins/mapsvg-lite-interactive-vector-maps/README.txt": (
        "=== MapSVG - Vector maps, Image maps, Google Maps ===", "8.14.0", "8.14.1"),
    "/wp-content/plugins/real-estate-listing-realtyna-wpl/readme.txt": (
        "=== Realtyna Organic IDX plugin + WPL Real Estate ===", "5.2.0", "5.3.0"),
    "/wp-content/plugins/wp-facturaone/readme.txt": (
        "=== FacturaONE para WooCommerce con VeriFactu ===", "5.35", "5.36"),
}


def query_keys(url):
    return parse_qs(url.query, keep_blank_values=True)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if OTHER:
            if url.path == "/":
                return self._send(200, "<html><body>Just another site</body></html>")
            return self._send(404, "Not found")
        if url.path == "/" and query.get("rest_route") == "/mapsvg/v1/post-types/post/field/ID":
            return self._mapsvg(query.get("_field_name", "ID"))
        if url.path == "/" and query.get("wplview") == "io" and query.get("wplformat") == "io":
            return self._wpl(query)
        if url.path == "/FONEfiles/" or (url.path == "/" and "FONEfiles" in query_keys(url)):
            return self._fone(query.get("i", ""))
        if url.path in READMES:
            name, old, new = READMES[url.path]
            return self._send(200, f"{name}\nStable tag: {old if VULN else new}\n", "text/plain")
        if url.path == "/administrator/components/com_sppagebuilder/sppagebuilder.xml":
            return self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component">\n'
                              f"\t<name>SP Page Builder</name>\n\t<version>{SPPB}</version>\n</extension>\n", "application/xml")
        self._send(404, "Not found")

    def _mapsvg(self, field):
        if BLOCK:
            return self._send(403, "Forbidden")
        m = re.fullmatch(r"(\d+)\*(\d+)", field)
        if VULN and m:
            return self._send(200, f'{{"items":["{int(m[1]) * int(m[2])}"]}}', "application/json")
        self._send(200, '{"items":[]}', "application/json")

    def _wpl(self, query):
        if BLOCK:
            return self._send(403, "Forbidden")
        if (query.get("public_key"), query.get("private_key")) != KEYS:
            return self._send(200, "ERROR: Signature is invalid.")
        # 5.3.0 upgraded in place keeps the keys but no longer ships the mobile commands
        if VULN and query.get("cmd") == "set_property" and query.get("commands_directory") == "mobile_application":
            return self._send(200, '{"error":["Authentication failed!"]}', "application/json")
        self._send(200, "ERROR: Command not found.")

    def _fone(self, token):
        if BLOCK:
            return self._send(404, "Not found")
        if not VULN:
            return self._send(403, "")
        if token == TOKEN:
            return self._send(302, "", headers={"Location": "http://noctis-fone.invalid/probe"})
        self._send(200, "<html></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
