#!/usr/bin/env python3
"""WordPress sites with Rankology SEO, EmpikPlace, TableOn, Kata Plus or Build App Online.

WP2205_PRODUCT: rankology | empik | tableon | kata | bao
WP2205_MODE: vuln | patched | unreachable (vulnerable readme, action not answered)
             | echo (reflects every POST body) | catchall (same answer for every request)
             | opml (Build App Online: the OPML document for any language)
             | french (vulnerable TableOn on a French site: translated error page)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP2205_PRODUCT", "rankology")
MODE = os.environ.get("WP2205_MODE", "patched")

# slug, readme file name, readme title, vulnerable version, fixed version
PRODUCTS = {
    "rankology": ("rankology-seo-all-in-one-seo-analytics", "readme.txt", "Rankology SEO - On-site SEO", "2.2.4", "2.2.5"),
    "empik": ("empik-for-woocommerce", "readme.txt", "EmpikPlace for Woocommerce", "1.4.3", "1.4.4"),
    "tableon": ("posts-table-filterable", "readme.txt", "TableOn - WordPress Posts Table Filterable ", "1.0.4.3", "1.0.4.4"),
    "kata": ("kata-plus", "readme.txt", "Kata Plus - Addons for Elementor", "1.5.3", "1.5.4"),
    # no fixed release exists: the patched variant stands for a corrected copy
    "bao": ("build-app-online", "README.txt", "Build App Online", "1.0.23", "1.0.24"),
}

LINK = '<a href="https://wordpress.org/documentation/article/faq-troubleshooting/">Learn more</a>'
CRITICAL = f'<p>There has been a critical error on this website.</p><p>{LINK}</p>'
CRITICAL_FR = ('<p>Il y a eu une erreur critique sur ce site.</p><p><a href="https://fr.wordpress.org/documentation/'
               'article/faq-troubleshooting/">En savoir plus</a></p>')
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links for Lab</title>\n'
        '\t\t<dateCreated>Thu, 24 Dec 2026 10:11:44 GMT</dateCreated>\n\t</head>\n\t<body>\n</body>\n</opml>\n')
STORE = '{"dotapp_settings":false,"dotapp_blocks":false,"dotapp_theme":false,"recentProducts":[],"stores":[]}'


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

    def _home(self):
        self._send(200, "<!DOCTYPE html><html><head><title>Lab</title></head><body>Hello world</body></html>")

    def do_GET(self):
        if MODE == "catchall":
            return self._home()
        slug, readme, title, old, new = PRODUCTS[PRODUCT]
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == f"/wp-content/plugins/{slug}/{readme}":
            version = new if MODE == "patched" else old
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "bao" and url.path == "/wp-admin/admin-ajax.php" and MODE != "unreachable" \
                and query.get("action") == ["build-app-online-store_details"]:
            lang = query.get("lang", ["en"])[0]
            if MODE == "opml" and lang != "en":
                return self._send(200, OPML, "text/xml")
            if MODE == "patched" or lang == "en":
                return self._send(200, STORE, "application/json")
            if lang == "../../../../wp-links-opml":
                return self._send(500, OPML + CRITICAL, "text/xml")
            return self._send(500, CRITICAL)
        if url.path == "/":
            return self._home()
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "echo":
            return self._send(200, raw, "application/json")
        if MODE == "catchall":
            return self._home()
        url = urlsplit(self.path)
        if MODE != "unreachable":
            if PRODUCT == "tableon" and url.path == "/wp-admin/admin-ajax.php":
                return self._tableon(parse_qs(raw))
            if PRODUCT == "kata" and url.path == "/" and "update-customizer" in url.query:
                return self._kata(raw)
        if url.path == "/":
            return self._home()
        self._send(400, "0")

    def _tableon(self, form):
        if form.get("action") != ["tableon_get_table_data"]:
            return self._send(400, "0")
        value = form.get("shortcode_args_set", [""])[0]
        if MODE in ("vuln", "french") and value == 'O:8:"stdClass":0:{}':
            return self._send(500, CRITICAL_FR if MODE == "french" else CRITICAL)
        self._send(200, '{"rows":[{"pid":1}],"count":1}')

    def _kata(self, raw):
        if MODE == "patched":
            return self._send(401, '{"success":false,"data":"Unauthorized access"}', "application/json")
        try:
            data = json.loads(raw)["data"]
        except (ValueError, KeyError, TypeError):
            return self._home()
        match = re.search(r's:6:"wp_css";s:\d+:"(.*?)";\}$', data)
        if match:
            css = re.sub(r"/\*.*?\*/", "", match.group(1))
            data = data[:match.start()] + f's:6:"wp_css";s:{len(css)}:"{css}";}}'
        self._send(200, json.dumps({"data": data}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
