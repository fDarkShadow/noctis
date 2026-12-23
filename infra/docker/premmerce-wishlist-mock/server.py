#!/usr/bin/env python3
"""Premmerce Wishlist popup mock (CVE-2026-54849, CVE-2026-97268, CVE-2026-97273).

PW_MODE: vuln (the injected UNION row is listed, the wishlist_key parameter and wishlist names are
printed raw) | patched (keys are bound, the parameter and names are sanitised).
PW_DIR: WordPress folder ("" = web root).
"""
import json
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PW_MODE", "patched")
NAMES = {}  # wishlist key -> name, created by anonymous visitors


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route")
        if url.path != os.environ.get("PW_DIR", "") + "/" or not route:
            return self._send(404, "Not found", "text/plain")
        delete = re.fullmatch(r"/premmerce/wishlist/delete/([a-zA-Z0-9]{13})", route[0])
        if delete:
            found = NAMES.pop(delete.group(1), None) is not None
            return self._send(200, json.dumps({"success": found}), "application/json; charset=UTF-8")
        if route != ["/premmerce/wishlist/add/popup"]:
            return self._send(404, "Not found", "text/plain")
        rows = ""
        m = re.search(r"premmerce_wishlist=([^;]*)", self.headers.get("Cookie", ""))
        if MODE == "vuln" and m:
            keys = json.loads(unquote(m.group(1)))
            for key in keys:
                if key in NAMES:
                    rows += '<span class="wl-form__checkbox-title">' + NAMES[key] + "</span>"
            hit = re.search(r'"\) UNION SELECT 1,2,CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\),4,5,6,7,0-- -$', keys[0])
            if hit:
                value = bytes.fromhex(hit.group(1)).decode() + str(int(hit.group(2)) * int(hit.group(3)))
                rows += '<span class="wl-form__checkbox-title">' + value + "</span>"
        if "wishlist_move_from" in query:
            key = query.get("wishlist_key", [""])[0]
            if MODE != "vuln" and not re.fullmatch(r"[a-z0-9]{13}", key):
                key = ""
            rows += '<input type="hidden" name="wishlist_key" value="' + key.replace('"', '\\"') + '">'
        html = '<div class="wl-modal wl-modal--sm"><form>' + rows + "</form></div>"
        return self._send(200, json.dumps(html), "application/json; charset=UTF-8")

    def do_POST(self):
        url = urlsplit(self.path)
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if url.path != os.environ.get("PW_DIR", "") + "/" or parse_qs(url.query).get("rest_route") != [
            "/premmerce/wishlist/add"
        ]:
            return self._send(404, "Not found", "text/plain")
        if self.headers.get("X-Requested-With") != "XMLHttpRequest":
            return self._send(302, "", "text/html", [("Location", "/")])
        name = form.get("wishlist_name", [""])[0]
        if MODE != "vuln":
            name = re.sub(r"<[^>]*>", "", name).strip()
        key = secrets.token_hex(7)[:13]
        NAMES[key] = name or "My wishlist"
        cookies = [
            ("Set-Cookie", "premmerce_wishlist=" + quote(json.dumps([key])) + "; path=/"),
            ("Set-Cookie", "premmerce_wishlist_add=deleted; Max-Age=0; path=/"),
        ]
        return self._send(200, json.dumps({"success": True}), "application/json; charset=UTF-8", cookies)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
