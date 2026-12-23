#!/usr/bin/env python3
"""WordPress mock for the CubeWP Framework (CVE-2026-13339) and User Access Manager (CVE-2026-18352) file reads.

WPL_APP    cubewp | uam | none   (which plugin is installed)
WPL_MODE   vuln | patched
WPL_VER    version announced by the readme (default: per app and mode)
WPL_PAGE   path of the page holding the CubeWP posts shortcode (default "/listing/"); empty = no such page
WPL_LINK   "0" = pages carry no REST discovery link
WPL_MEDIA  "0" = the site has no public media (User Access Manager)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("WPL_APP", "none")
VULN = os.environ.get("WPL_MODE", "patched") == "vuln"
PAGE = os.environ.get("WPL_PAGE", "/listing/")
MEDIA = os.environ.get("WPL_MEDIA", "1") != "0"
LINK = os.environ.get("WPL_LINK", "1") != "0"
VERSIONS = {"cubewp": ("1.1.30", "1.1.31"), "uam": ("2.3.15", "2.3.16")}
TITLES = {"cubewp": ("cubewp-framework", "CubeWP Framework"), "uam": ("user-access-manager", "User Access Manager")}
NONCE = "5a1f0c9d7e"
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _site(self):
        scheme = "https" if hasattr(self.connection, "cipher") else "http"
        return f"{scheme}://{self.headers.get('Host', 'localhost')}"

    def _page(self, inner):
        site = self._site()
        link = f'<link rel="https://api.w.org/" href="{site}/wp-json/" />' if LINK else ""
        return (f'<!DOCTYPE html><html><head>{link}</head>'
                f'<body><a href="/listing/">Listing</a> <a href="/sample-page/">Sample</a>{inner}</body></html>')

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if APP in TITLES and url.path == f"/wp-content/plugins/{TITLES[APP][0]}/readme.txt":
            ver = os.environ.get("WPL_VER") or VERSIONS[APP][0 if VULN else 1]
            self._send(200, f"=== {TITLES[APP][1]} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n* Release.\n",
                       "text/plain")
        elif APP == "uam" and url.path == "/wp-json/wp/v2/media":
            self._send(200, json.dumps([{"id": 4, "type": "attachment"}] if MEDIA else []), "application/json")
        elif APP == "uam" and "uamgetfile" in query:
            target = query["uamgetfile"][0]
            if VULN and query.get("attachment_id") == ["4"] and target.endswith("../etc/passwd"):
                self._send(200, PASSWD, "text/plain")
            else:
                self._send(404, self._page("Not found"))
        elif APP == "cubewp" and PAGE and url.path == PAGE:
            params = json.dumps({"post_type": "post", "load_via_ajax": "yes", "nonce": NONCE})
            self._send(200, self._page(f'<div class="cubewp-ajax-posts-container" data-parameters="{params}"></div>'))
        elif url.path in ("/", "/sample-page/", "/listing/"):
            self._send(200, self._page("Hello"))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if APP != "cubewp" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php" \
                or form.get("action") != ["cubewp_posts_output"]:
            self._send(400, "0", "text/plain")
            return
        if form.get("nonce") != [NONCE]:
            self._send(403, "-1", "text/plain")
            return
        url = form.get("prev_icon[url]", [""])[0]
        arrow = url
        # as the plugin does: the address must start with the site's own URL to be read from disk
        if VULN and form.get("cwp_enable_slider") == ["yes"] and "prev_icon[value][url]" in form \
                and url.startswith(self._site() + "/") and url.endswith("../etc/passwd"):
            arrow = PASSWD
        content = f'<div class="cubewp-posts-shortcode" data-prev-arrow="{arrow}"></div>'
        self._send(200, json.dumps({"success": True, "data": {"content": content}}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
