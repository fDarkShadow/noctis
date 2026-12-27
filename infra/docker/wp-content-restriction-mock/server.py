#!/usr/bin/env python3
"""WordPress content restriction plugins whose restriction the REST API may ignore.

MOCK_PLUGIN  plugin slug (see PLUGINS)
MOCK_MODE    vuln     affected release, a restricted page is returned by the REST API
             patched  fixed release, the REST API refuses the restricted page
             old      affected release with the REST API closed (version only)
             newer    later release, REST protection left off (content still returned)
             open     fixed release, nothing is restricted
             other    another plugin's readme under the same path
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# slug: (readme title, affected version, fixed version, later version)
PLUGINS = {
    "simple-page-access-restriction": ("Simple Page Access Restriction", "1.0.21", "1.0.23", ""),
    "armember-membership": ("ARMember", "4.0.24", "4.0.25", ""),
    "buddypress-members-only": ("BuddyPress Members Only", "3.4.8", "3.6.3", "3.6.3"),
    "wordpress-access-control": ("WordPress Access Control", "4.0.13", "4.0.14", ""),
    "jonradio-private-site": ("My Private Site", "3.0.14", "3.1.0", "4.2.3"),
}

SLUG = os.environ.get("MOCK_PLUGIN", "simple-page-access-restriction")
MODE = os.environ.get("MOCK_MODE", "patched")
NAME, AFFECTED, FIXED, NEWER = PLUGINS[SLUG]
VERSION = {"vuln": AFFECTED, "old": AFFECTED, "newer": NEWER}.get(MODE, FIXED)
# ARMember and WordPress Access Control leave restricted entries out of REST collections
ARMEMBER = SLUG == "armember-membership"
UNLISTED = SLUG in ("armember-membership", "wordpress-access-control")
SECRET = 4


def readme():
    if MODE == "other":
        return "=== Contact Widgets ===\nStable tag: 1.0.0\n"
    if SLUG == "buddypress-members-only":
        return f"=== BuddyPress Members Only ===\nStable tag:trunk\n\n== Changelog ==\n= Version {VERSION} =\nfixes\n"
    return f"=== {NAME} ===\nStable tag: {VERSION}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _base(self):
        scheme = "https" if hasattr(self.connection, "cipher") else "http"
        return f"{scheme}://{self.headers.get('Host', 'localhost')}"

    def _entry(self, number, slug, text):
        return {"id": number, "type": "page", "guid": {"rendered": f"{self._base()}/?page_id={number}"},
                "link": f"{self._base()}/{slug}/", "content": {"rendered": f"<p>{text}</p>\n", "protected": False}}

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        public = self._entry(2, "sample-page", "Public sample page.")
        secret = self._entry(SECRET, "secret", "Members only text.")
        leak = MODE in ("vuln", "newer", "open")
        if url.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(200, readme(), "text/plain")
        if route:
            if MODE == "old":
                return self._send(401, '{"code":"rest_disabled","message":"Only authenticated users."}')
            if route == "/wp/v2/pages":
                items = [public] if UNLISTED or not leak else [secret, public]
                return self._send(200, json.dumps(items))
            if route == "/wp/v2/posts":
                return self._send(200, "[]")
            if route == f"/wp/v2/pages/{SECRET}":
                if leak:
                    return self._send(200, json.dumps(secret))
                return self._send(200 if ARMEMBER else 403, '{"errors":{"rest_restricted":["Not allowed."]}}')
            return self._send(404, '{"code":"rest_post_invalid_id","data":{"status":404}}')
        if url.path == "/secret/" and MODE != "open":
            target = {
                "armember-membership": "/?restricted=page",
                "simple-page-access-restriction": "/",
            }.get(SLUG, "/wp-login.php?redirect_to=%2Fsecret%2F")
            return self._send(302, "", "text/html", self._base() + target)
        if url.path in ("/", "/sample-page/", "/secret/"):
            return self._send(200, "<html><body>WordPress</body></html>", "text/html")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
