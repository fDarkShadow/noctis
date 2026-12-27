#!/usr/bin/env python3
"""Cookie deserialization behaviour of two closed WordPress plugins (CVE-2024-56058, CVE-2024-56059).

LOT4150_PRODUCT: vrpconnector or partners. LOT4150_MODE: vuln, patched, plus
echo (vrpconnector: reflects the cookie), no_page (partners: readme only), no_cookie (partners: the cookie
never reaches the plugin, as after a redirect), always_in (partners: page says logged in for everyone), other (partners: another product).
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# LOT4150_PRODUCT=pages: the version hosts, {"/path": {"body": "...", "ct": "..."}} in HPV_PAGES, 404 elsewhere
PRODUCT = os.environ.get("LOT4150_PRODUCT", "vrpconnector")
PAGES = json.loads(os.environ.get("HPV_PAGES", "{}"))
MODE = os.environ.get("LOT4150_MODE", "patched")


def array_object(raw):
    """Inner storage of a serialized ArrayObject whose declared length is right, else None."""
    m = re.fullmatch(r'C:11:"ArrayObject":(\d+):\{(.*)\}', raw, re.S)
    return m.group(2) if m and int(m.group(1)) == len(m.group(2)) else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def cookie(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return unquote(v)
        return ""

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT == "pages":
            page = PAGES.get(url.path)
            if page is None:
                return self._send(404, "Not found")
            return self._send(200, page.get("body", ""), page.get("ct", "text/html"))
        if PRODUCT == "vrpconnector":
            if url.path != "/" or query.get("action") != ["favorites"] or query.get("slug") != ["json"]:
                return self._send(404, "Not found")
            raw = self.cookie("vrpFavorites")
            if MODE == "echo":
                return self._send(200, raw)
            inner = array_object(raw)
            if MODE == "vuln" and inner is not None:
                ids = re.findall(r"i:\d+;i:(\d+);", inner.split("m:")[0].split("{", 1)[1])
                return self._send(200, "[" + ",".join(ids) + "]")
            return self._send(200, "[]")

        if MODE not in ("other", "always_in") and url.path == "/wp-content/plugins/partners/readme.txt":
            version = "0.3.0" if MODE == "patched" else "0.2.0"
            return self._send(200, "=== Plugin Name ===\nContributors: x\nStable tag: %s\n\n"
                                   "[partners_login_form]\n" % version, "text/plain")
        if url.path == "/" and query.get("pagename") == ["partners"] and MODE in ("vuln", "patched", "always_in", "no_cookie"):
            logged = MODE == "always_in"
            if MODE == "vuln":
                try:
                    raw = base64.b64decode(self.cookie("mighty_partners_login")).decode()
                except ValueError:
                    raw = ""
                logged = 's:5:"email"' in (array_object(raw) or "")
            return self._send(200, "<p>You are logged %s.</p>" % ("in" if logged else "out"))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
