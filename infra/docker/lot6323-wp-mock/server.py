#!/usr/bin/env python3
"""WordPress mock for the lot 6323 missing authorization and authentication bypass tests.

MOCK_CASE picks the plugin (icegram, iris, sendy, depicter, ahachat).
MOCK_MODE: vuln, patched, inactive (vulnerable readme, hooks not registered), filtered (vulnerable readme,
admin-ajax refused by a filter), too_old (IRIS 1.0, before the affected code), stale (Depicter refuses visitors but its readme still shows 4.0.4) or catchall
(another product that answers with a readme and a 400 error of its own).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

CASE = os.environ.get("MOCK_CASE", "")
MODE = os.environ.get("MOCK_MODE", "patched")


def readme(title, stable, *headings):
    log = "".join(f"\n= {h} =\n* Notes\n" for h in headings)
    return f"=== {title} ===\nStable tag: {stable}\n\n== Changelog ==\n{log}"


DEPICTER = "Popup and Slider Builder by Depicter - Add Email collecting Popup"
# case -> (slug, readme file, vulnerable readme, fixed readme or None when there is no fixed release)
PLUGINS = {
    "icegram": ("icegram", "readme.txt",
                readme("Icegram Engage \u2013 Ultimate WP Popup Builder", "3.1.35"),
                readme("Icegram Engage \u2013 Ultimate WP Popup Builder", "3.1.36")),
    # The real 1.3 and 1.4 readmes both keep "Stable tag: 1.2": only the changelog tells them apart.
    "iris": ("checkout-gateway-iris", "README.txt",
             readme("Checkout Gateway for IRIS", "1.2", "1.0", "1.1", "1.2", "1.3"),
             readme("Checkout Gateway for IRIS", "1.2", "1.0", "1.1", "1.2", "1.3", "1.4")),
    "sendy": ("sendy", "readme.txt", readme("Sendy", "3.4.2"), readme("Sendy", "3.4.3")),
    "depicter": ("depicter", "readme.txt", readme(DEPICTER, "4.0.4"), readme(DEPICTER, "4.0.5")),
    "ahachat": ("ahachat-messenger-marketing", "readme.txt",
                readme("AhaChat Messenger Marketing", "1.1"), None),
}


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
        slug, name, old, fixed = PLUGINS[CASE]

        if url.path == f"/wp-content/plugins/{slug}/{name}":
            if MODE == "catchall":
                return self._send(200, readme("Other Plugin", "1.0", "1.0"), "text/plain")
            text = fixed if MODE == "patched" else old
            if MODE == "too_old":
                text = readme("Checkout Gateway for IRIS", "1.0", "1.0.0")
            if text is None:
                return self._send(404, "Not found")
            return self._send(200, text, "text/plain; charset=UTF-8")

        if url.path == "/wp-admin/admin-ajax.php":
            action = (parse_qs(url.query).get("action") or [""])[0]
            if MODE == "catchall":
                return self._send(400, '{"errors":["id is required."]}', "application/json")
            if MODE == "filtered":
                return self._send(403, "Forbidden")
            if MODE == "inactive":
                return self._send(400, "0")
            if CASE == "depicter" and action == "depicter-document-condition-options":
                if MODE == "vuln":
                    return self._send(400, '{"errors":["query is required."]}', "application/json")
                return self._send(401, '{"errors":"Not an authorized user."}', "application/json")
            if CASE == "ahachat" and action == "ahachat_parse_edit_list_product" and MODE == "vuln":
                return self._send(200, "")
            return self._send(400, "0")

        return self._send(200, "<!DOCTYPE html>\n<html><head><title>Site</title></head><body>Home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
