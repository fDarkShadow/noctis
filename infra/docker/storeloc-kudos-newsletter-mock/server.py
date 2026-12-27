#!/usr/bin/env python3
# Mock of four WordPress plugins: G Web Pro Store Locator (CVE-2024-11682), Newsletter Subscriptions (CVE-2024-11683),
# Kudos Donations (CVE-2024-11684, -11685) and WhatsApp click to chat / manycontacts-bar (CVE-2024-11686).
# MOCK_PRODUCT picks one, MOCK_MODE: vuln, patched, other (another plugin's readme), echo (every page repeats the
# query), noform (store locator without a locator page). MOCK_PREFIX installs WordPress in a subdirectory.
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "storelocator")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
PATCHED = MODE == "patched"

# product: (slug, readme title, contributor, vulnerable version, later version)
PLUGINS = {
    "storelocator": ("gwebpro-store-locator", "G Web Pro Store Locator", "G Web Pro", "2.0.1", "2.2"),
    "newsletter": ("newsletter-subscriptions", "Newsletter Subscriptions", "hanif-khan", "2.1", "2.2"),
    "kudos": ("kudos-donations", "Kudos Donations - Easy donations and payments with Mollie", "iseardmedia", "3.2.9", "3.3.0"),
    "whatsapp": ("manycontacts-bar", "WhatsApp \U0001F680 click to chat", "woorank", "3.0.4", "3.0.5"),
}
SLUG, TITLE, AUTHOR, VULN_VERSION, FIXED_VERSION = PLUGINS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED else VULN_VERSION


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n"
    tag = "" if PRODUCT == "newsletter" else f"Stable tag: {VERSION}\n"
    return f"=== {TITLE} ===\nContributors: {AUTHOR}\nTags: {SLUG.split('-')[0]}\n{tag}\n== Changelog ==\n= {VERSION} =\n* change\n\n= 1.0 =\n* first\n"


def locator(q):
    # WordPress slashes $_GET, so a quote arrives with a backslash in front of it.
    value = q.replace('"', '\\"')
    if PATCHED:
        value = value.replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
    return ('<input id="searchTextField" type="text" onClick="this.select();" />\n'
            '<input id="search" type="text" placeholder="Search by Keyword" onClick="this.select();" value="'
            + value + '" />')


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
        if MODE == "echo":
            return self._send(200, "<html><body>" + unquote(url.query) + "</body></html>")
        if PREFIX and not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        form = PRODUCT == "storelocator" and MODE not in ("noform", "other")
        if path == f"/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(200, readme(), "text/plain; charset=UTF-8")
        if path == "/wp-json/wp/v2/pages" and form:
            link = f"http://wp.local{PREFIX}/find-us/"
            pages = [{"link": link, "content": {"rendered": locator("")}}]
            return self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if path == "/find-us/" and form:
            return self._send(200, "<html><body>" + locator(query.get("q", [""])[0]) + "</body></html>")
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
