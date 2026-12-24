#!/usr/bin/env python3
"""Essential Real Estate mock: CVE-2025-30849 layout_style file inclusion."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ERE_MODE", "patched")

OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links for Lab</title>\n'
        '\t\t<dateCreated>Thu, 24 Dec 2026 14:00:00 GMT</dateCreated>\n'
        '\t\t<!-- generator="WordPress/6.8.3" -->\n\t</head>\n\t<body>\n</body>\n</opml>\n')

NONCE = "1df9d6aea6"
AJAX = "/wp-admin/admin-ajax.php"
README = "=== Essential Real Estate ===\nContributors: g5theme\nStable tag: %s\n"
TOKEN = ('<div class="filter-wrap" data-admin-url="/wp-admin/admin-ajax.php?'
         'ere_property_featured_fillter_city_ajax_nonce=' + NONCE + '"></div>')


class Handler(BaseHTTPRequestHandler):
    """Modes: vuln (token on the home page), vuln_rest (token only in the REST page list), vuln_notoken,
    patched (5.2.1, unknown layouts fall back), catchall (5.2.1, every layout answers the export), other."""

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if MODE == "other":
            return self._send(200, "<html><body>Another site</body></html>")
        if url.path == "/wp-content/plugins/essential-real-estate/readme.txt":
            return self._send(200, README % ("5.2.1" if MODE in ("patched", "catchall") else "5.2.0"), "text/plain")
        if url.path == "/" and "rest_route" in q:
            body = '[{"content":{"rendered":"%s"}}]' % (TOKEN.replace('"', '\\"') if MODE == "vuln_rest" else "")
            return self._send(200, body, "application/json")
        if url.path == "/":
            token = "" if MODE in ("vuln_rest", "vuln_notoken") else TOKEN
            return self._send(200, "<html><body>" + "x" * 40000 + token + "</body></html>")
        if url.path == AJAX and q.get("action") == ["ere_property_featured_fillter_city_ajax"]:
            if q.get("ere_property_featured_fillter_city_ajax_nonce") != [NONCE]:
                return self._send(200, '{"success":false,"data":"Access Deny!"}', "application/json")
            layout = q.get("layout_style", [""])[0]
            if MODE == "catchall" or (MODE.startswith("vuln") and layout == "../" * 8 + "wp-links-opml"):
                return self._send(200, OPML)
            if MODE.startswith("vuln"):
                return self._send(200, "")
            return self._send(200, '<div class="ere-property-featured"></div>')
        return self._send(404, "Not found")

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
