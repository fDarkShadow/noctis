#!/usr/bin/env python3
"""WordPress mock for Christmas Greetings (cg), LuckyWP Table of Contents (lwp) and Contact Form by BestWebSoft (cf)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "cg")
# vuln | patched | other (site without the plugin) | echo (every page repeats the query) | noreadme | versiononly
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

README = {
    # (title line, vulnerable release, fixed release)
    "cg": ("\ufeff=== Christmas Greetings ===", "christmas-greetings", "1.2.5", "1.2.8"),
    "lwp": ("=== LuckyWP Table of Contents ===", "luckywp-table-of-contents", "2.1.5", "2.1.6"),
    "cf": ("=== Contact Form by BestWebSoft - Advanced Contact Us Form Builder for WordPress ===",
           "contact-form-plugin", "4.2.8", "4.2.9"),
}
TITLE, SLUG, OLD, NEW = README[PRODUCT]
VERSION = NEW if MODE == "patched" else OLD
ESCAPE = MODE == "patched"
REFLECTS = MODE not in ("other", "versiononly")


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

    def _route(self, form):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, "<p>" + html.escape(self.path) + "</p><p>" + html.escape(str(form)) + "</p>")
        if path == f"/wp-content/plugins/{SLUG}/readme.txt" and MODE not in ("other", "noreadme"):
            return self._send(200, f"{TITLE}\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Update.\n",
                              "text/plain")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            pages = []
            if PRODUCT == "cf" and REFLECTS:
                pages = [{"link": f"http://example.test{PREFIX}/?page_id=4"}]
            return self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        if PRODUCT == "cg" and path == "/":
            return self._cg(query)
        if PRODUCT == "cf" and path == "/" and query.get("page_id") == ["4"] and REFLECTS:
            return self._cf(form)
        if path == "/":
            return self._send(200, "<html><body>A site</body></html>")
        return self._send(404, "Not found")

    def _cg(self, query):
        if not REFLECTS:
            return self._send(200, "<html><body>A site</body></html>")
        page = ['<script src="/wp-content/plugins/christmas-greetings/christmas/js/cristmas.js"></script>']
        if query.get("preview_techno") == ["preview"] and query.get("gift_radio_tc") == ["gift_enable"] \
                and query.get("greetings") == ["coupon"]:
            code = query.get("code", [""])[0]
            if ESCAPE:
                code = html.escape(code)
            page.append(f'<div class="cuppon-code"><a href="#">code:<span id="coupon_text">{code}</span></a></div>')
        return self._send(200, "<html><head>" + "".join(page) + "</head><body></body></html>")

    def _cf(self, form):
        # sanitize_text_field strips tags but keeps quotes; 4.2.9 also runs esc_html.
        fields = []
        for name in ("address", "subject"):
            value = form.get(f"cntctfrm_contact_{name}", [""])[0]
            if ESCAPE:
                value = html.escape(value)
            fields.append(f'<input class="text" type="text" size="40" value="{value}" '
                          f'name="cntctfrm_contact_{name}" id="cntctfrm_contact_{name}" />')
        return self._send(200, '<form method="post" id="cntctfrm_contact_form">' + "".join(fields) + "</form>")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
