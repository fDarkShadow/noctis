#!/usr/bin/env python3
"""Sign-up Sheets shortcode injection through task_id (CVE-2025-26996).

SUS_MODE=vuln     release 2.3.0.1: a second task_id entry closes [sign_up_form] and its shortcode is rendered
SUS_MODE=patched  release 2.3.1: task ids are cast to integers
SUS_VERSION       overrides the announced release (e.g. an affected version whose sheet page is not injectable)
SUS_PRETTY=1      sheet links use pretty permalinks (/sheet/<slug>/)
SUS_NO_SHEET=1    the site has no public sheet
"""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SUS_MODE", "patched") == "vuln"
VERSION = os.environ.get("SUS_VERSION") or ("2.3.0.1" if VULN else "2.3.1")
PRETTY = os.environ.get("SUS_PRETTY") == "1"
NO_SHEET = os.environ.get("SUS_NO_SHEET") == "1"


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
        link = "/sheet/bake-sale/" if PRETTY else "/?dlssus_sheet=bake-sale"
        join = "?" if PRETTY else "&#038;"
        if url.path == "/wp-content/plugins/sign-up-sheets/readme.txt":
            return self._send(200, f"=== Sign-up Sheets ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Maintenance.\n", "text/plain")
        if url.path == "/" and query.get("post_type") == ["dlssus_sheet"]:
            items = "" if NO_SHEET else f'<a href="http://{self.headers.get("Host")}{link}">Bake sale</a>'
            return self._send(200, f'<link href="http://{self.headers.get("Host")}/sheet/feed/" />{items}')
        if not NO_SHEET and (url.path == "/sheet/bake-sale/" or query.get("dlssus_sheet") == ["bake-sale"]):
            if "task_id[0]" not in query:
                return self._send(200, f'<a href="{link}{join}task_id=13#dls-sus-sheet-12">Sign up</a>')
            extra = query.get("task_id[1]", [""])[0]
            out = '<form class="dls-sus-signup-form"></form>'
            found = re.search(r"\[caption id=(\S+) width=\d+ caption=(\S+)\]", extra)
            if VULN and found:
                mark, text = escape(found.group(1)), escape(found.group(2))
                out += f'<figure id="{mark}" aria-describedby="caption-{mark}" class="wp-caption alignnone">x<figcaption class="wp-caption-text">{text}</figcaption></figure>'
            else:
                out += f'<input type="hidden" name="_wp_http_referer" value="{escape(self.path)}">'
            return self._send(200, out)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
