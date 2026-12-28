#!/usr/bin/env python3
"""WordPress mock for lot 6092: pootle button, Affiliate Tools Viet Nam, Chatter,
DsgnWrks Twitter Importer and InFunding.

LOT_MODE: vuln (last affected releases) or patched (a later, fixed release).
LOT_PREFIX: directory WordPress lives under (e.g. /blog).
LOT_PRODUCT: name in every readme title (another product must stay clean).
LOT_NO_ASSET: the home page links no Chatter stylesheet.
LOT_NO_CATEGORY: the InFunding category sitemap is empty.
LOT_ESCAPE: the InFunding keyword is escaped whatever the release says.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PREFIX = os.environ.get("LOT_PREFIX", "")
OTHER = os.environ.get("LOT_PRODUCT", "")
NO_ASSET = os.environ.get("LOT_NO_ASSET") == "1"
NO_CATEGORY = os.environ.get("LOT_NO_CATEGORY") == "1"
ESCAPE = os.environ.get("LOT_ESCAPE") == "1" or not VULN


def pick(old, new):
    return old if VULN else new


READMES = {
    "pootle-button/README.txt": (
        f"=== {OTHER or 'pootle button'} ===\nStable tag: {pick('1.2.0', '1.2.1')}\n"
    ),
    "affiliate-tools-viet-nam/readme.txt": (
        f"=== {OTHER or 'Affiliate Tools Việt Nam'} ===\nStable tag: 3.5.15\n\n== Changelog ==\n\n"
        f"= 0.3.16 =\n* note\n\n= 0.3.9, 0.3.16, {pick('0.3.17', '0.3.18')} =\n\n* note\n"
    ),
    "chatter/readme.txt": (
        f"=== {OTHER or 'Chatter'} ===\r\nStable tag: trunk\r\n\r\n"
        "Chatter - WordPress chat to support your customers 24/7.\r\n\r\n== Changelog ==\r\n1.0 - first release\r\n"
    ),
    "dsgnwrks-twitter-importer/readme.txt": (
        f"=== Plugin Name ===\n{OTHER or 'DsgnWrks Twitter Importer'}\n\nRequires at least: 3.1\n"
        f"Version: {pick('1.1.4', '1.1.5')}\n\n== Changelog ==\n\n= {pick('1.1.4', '1.1.5')} =\n* note\n\n= 1.1.3 =\n* note\n"
    ),
    "infunding/readme.txt": (
        f"\ufeff=== {OTHER or 'InFunding - Plugin for Charity & Crowdfunding Website'} ===\n"
        f"Stable tag: 4.3\n\n== Changelog ==\n\n= {pick('1.0', '1.1')} =\n\n* note\n"
    ),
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
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        plugins = "/wp-content/plugins/"
        if path.startswith(plugins) and path[len(plugins):] in READMES:
            return self._send(200, READMES[path[len(plugins):]], "text/plain; charset=UTF-8")
        if path == "/" and query.get("sitemap") == ["taxonomies"]:
            # Pretty permalinks under a prefix, plain ones at the root.
            term = "/inf-category/health/" if PREFIX else "/?infunding_category=health"
            loc = "" if NO_CATEGORY else f"<url><loc>http://wp.example{PREFIX}{term}</loc></url>"
            return self._send(200, f"<urlset>{loc}</urlset>", "application/xml; charset=UTF-8")
        if path == "/inf-category/health/" or (path == "/" and query.get("infunding_category") == ["health"]):
            keyword = query.get("keyword", [""])[0]
            if ESCAPE:
                keyword = html.escape(keyword)
            return self._send(200, f'<input type="text" class="filter-field" name="keyword" value="{keyword}"/>')
        if path == "/":
            link = "" if NO_ASSET else (
                f"<link rel='stylesheet' href='http://wp.example{PREFIX}/wp-content/plugins/chatter//"
                f"front/css/chatter-theme.css?ver={pick('1.0.1', '1.0.2')}' />"
            )
            return self._send(200, f"<html><head>{link}</head><body>Home</body></html>")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
