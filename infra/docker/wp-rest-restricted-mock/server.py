#!/usr/bin/env python3
"""WordPress sites whose restriction plugin leaves content readable through the REST API (no real product code).

WPR_PRODUCT  s2member (CVE-2024-0899) | arc (Anonymous Restricted Content, CVE-2024-0909)
             | fx (f(x) Private Site, CVE-2024-0906)
WPR_MODE     vuln | patched | open (vulnerable version installed, nothing restricted or site not private)

Replies follow what WordPress 6.4 with the official plugin packages answered.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WPR_PRODUCT", "s2member")
MODE = os.environ.get("WPR_MODE", "patched")

SLUGS = {
    "s2member": ("s2member", "readme.txt", "s2Member – Excellent for All Kinds of Memberships", "230815", "240315"),
    "arc": ("anonymous-restricted-content", "README.txt", "Anonymous Restricted Content", "1.6.2", "1.6.6"),
    "fx": ("fx-private-site", "readme.txt", "f(x) Private Site", "1.2.1", "9.9.9"),
}
SLUG, README, NAME, VULN_VERSION, FIXED_VERSION = SLUGS[PRODUCT]

# id -> (type, slug, restricted)
ITEMS = {
    8: ("pages", "join", False),
    7: ("pages", "members-page", MODE != "open"),
    6: ("pages", "public-page", False),
    5: ("posts", "members-secret", MODE != "open"),
    4: ("posts", "public-one", False),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, value):
        # WordPress escapes the slashes of the JSON it serves.
        self._send(code, json.dumps(value, separators=(",", ":")).replace("/", "\\/"))

    def _link(self, slug):
        return "http://%s/%s/" % (self.headers.get("Host", "localhost"), slug)

    def _item(self, item_id, fields):
        kind, slug, _ = ITEMS[item_id]
        full = {
            "id": item_id,
            "link": self._link(slug),
            "content": {"rendered": "<p>body of %s</p>\n" % slug, "protected": False},
            "meta": {"footnotes": ""},
        }
        if PRODUCT == "arc":
            full["meta"]["arc_restricted_post"] = ITEMS[item_id][2]
        return {k: v for k, v in full.items() if fields is None or k in fields}

    def _rest(self, route, query):
        fields = query["_fields"][0].split(",") if "_fields" in query else None
        parts = route.strip("/").split("/")
        if len(parts) < 3 or parts[0] != "wp" or parts[2] not in ("posts", "pages"):
            return self._json(404, {"code": "rest_no_route"})
        if PRODUCT == "fx" and MODE == "patched":
            return self._json(401, {"code": "rest_login_required"})
        kind = parts[2]
        if len(parts) == 3:
            ids = [i for i, item in sorted(ITEMS.items(), reverse=True) if item[0] == kind]
            if PRODUCT == "s2member":
                # s2Member also removes restricted items from list queries.
                ids = [i for i in ids if not ITEMS[i][2]]
            if PRODUCT == "arc" and (MODE == "patched" or (fields is None or "meta" in fields)):
                ids = [i for i in ids if not ITEMS[i][2]]
            return self._json(200, [self._item(i, fields) for i in ids])
        item_id = int(parts[3]) if parts[3].isdigit() else 0
        if item_id not in ITEMS or ITEMS[item_id][0] != kind:
            return self._json(404, {"code": "rest_post_invalid_id", "data": {"status": 404}})
        if ITEMS[item_id][2]:
            if PRODUCT == "s2member" and MODE == "patched":
                return self._json(403, {"code": "rest_forbidden", "data": {"status": 403}})
            if PRODUCT == "arc" and (MODE == "patched" or fields is None or "meta" in fields):
                return self._json(200, {"errors": {"rest_restricted_content": [
                    "This content was restricted from anonymous access."]},
                    "error_data": {"rest_restricted_content": {"status": 401}}})
        return self._json(200, self._item(item_id, fields))

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/%s/%s" % (SLUG, README):
            version = FIXED_VERSION if MODE == "patched" else VULN_VERSION
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (NAME, version), "text/plain")
        if url.path == "/" and "rest_route" in query:
            return self._rest(query["rest_route"][0], query)
        if PRODUCT == "fx" and MODE != "open" and url.path == "/":
            return self._send(302, "", "text/html", [("Location", "http://%s/wp-login.php?redirect_to=%%2F&reauth=1"
                                                      % self.headers.get("Host", "localhost"))])
        if PRODUCT == "s2member":
            for item_id, (kind, slug, restricted) in ITEMS.items():
                if url.path == "/%s/" % slug and restricted:
                    location = "/join/?_s2member_vars=%s..level..0..%s..%d..eA%%3D%%3D" % (kind[:-1], kind[:-1], item_id)
                    return self._send(301, "", "text/html", [("Location", location)])
        if url.path == "/" or url.path.strip("/") in [item[1] for item in ITEMS.values()]:
            return self._send(200, "<html><body>site</body></html>", "text/html")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
