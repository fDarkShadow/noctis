#!/usr/bin/env python3
"""WordPress plugin mock for lot 5411: Piotnet Addons, Open Graph, Floating Action Buttons, WP SecureSubmit.

LOT_PRODUCT picks the plugin, MOCK_MODE=vuln|patched its release,
LOT_VARIANT=subdir|noproof|plain|noreadme|old|catchall|other.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")
PREFIX = "/wordpress" if VARIANT == "subdir" else ""

# slug, readme title, vulnerable release, fixed release
PLUGINS = {
    "piotnet": ("piotnet-addons-for-elementor", "Piotnet Addons For Elementor", "2.4.29", "2.4.30"),
    "opengraph": ("opengraph", "Open Graph", "1.11.2", "1.11.3"),
    "fab": ("floating-action-buttons", "Floating Action Buttons", "0.9.0", "1.0.1"),
    "securesubmit": ("securesubmit", "WP SecureSubmit", "1.5.20", "1.5.21"),
}
SLUG, TITLE, OLD, NEW = PLUGINS.get(PRODUCT, ("none", "None", "1.0", "1.1"))


def readme():
    tag = OLD if VULN else NEW
    if VARIANT == "old":
        tag = "1.5.17"
    if PRODUCT == "securesubmit":
        return f"=== {TITLE} ===\nStable tag: trunk\n\n== Changelog ==\n= {tag} =\n* Release\n\n= 1.5.0 =\n"
    return f"=== {TITLE} ===\nContributors: mock\nStable tag: {tag}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")), "application/json; charset=UTF-8")

    def _rest(self, route, query):
        if route.startswith("/wp/v2/") and route.count("/") == 3:
            if PRODUCT == "opengraph" and query.get("per_page"):
                if VARIANT == "noproof" or not route.endswith("/posts"):
                    return self._json(200, [])
                return self._json(200, [{"id": 8, "content": {"protected": True}}, {"id": 1, "content": {"protected": False}}])
        if PRODUCT == "piotnet":
            if route == "/wp/v2/posts/7" and VARIANT != "noproof":
                return self._json(401, {"code": "rest_forbidden", "message": "Sorry", "data": {"status": 401}})
            if route == "/wp/v2/posts/1":
                return self._json(200, {"id": 1})
        return self._json(404, {"code": "rest_post_invalid_id", "message": "Invalid post ID.", "data": {"status": 404}})

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "other":
            return self._send(404, "Not found")
        if VARIANT == "catchall":
            return self._send(200, '<html lang="en-US"><body>Welcome</body></html>')
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        if path == f"/wp-content/plugins/{SLUG}/readme.txt" and VARIANT != "noreadme":
            return self._send(200, readme())
        if path == "/" and "rest_route" in query:
            return self._rest(query["rest_route"][0], query)
        if PRODUCT == "opengraph" and path == "/" and query.get("p") == ["8"]:
            text = "Members only words" if VULN else "This content is password protected."
            return self._send(200, '<html lang="en-US"><head>'
                              f'<meta property="og:description" name="og:description" content="{text}" />'
                              '</head><body><form class="post-password-form"></form></body></html>')
        return self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode(errors="replace")).items()}
        if VARIANT in ("other", "catchall"):
            return self.do_GET()
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if PRODUCT == "securesubmit" and path == "/" and "export_transaction" in form:
            if VULN and VARIANT != "noproof":
                return self._send(200, '"transaction_id","amount","product_id","time","billing_name","billing_address"\n',
                                  "text/csv; charset=UTF-8")
            return self._send(200, "<html><body>Home</body></html>")
        if path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if PRODUCT == "piotnet" and form.get("action") == "pafe_posts_list":
            if form.get("post_type") != "post" or form.get("term_id") != "0" or VARIANT == "noproof":
                return self._send(200, '<div class="pafe-posts-list__post-inner">\n</div>')
            host = f"http://{self.headers.get('Host')}{PREFIX}"
            # plain permalinks: published posts use ?p= too
            links = [f"{host}/?p=1"] if VARIANT == "plain" else [f"{host}/hello-world/"]
            if VULN:
                links.insert(0, f"{host}/?p=7")
            cards = "".join(f'<a class="pafe-card-right__thumbnail" href="{link}"></a>' for link in links)
            return self._send(200, f'<div class="pafe-posts-list__post-inner">{cards}</div>')
        if PRODUCT == "fab" and form.get("action") == "get_floating_action_button_ajax_search_results":
            if not VULN:
                return self._send(403, "-1")
            if VARIANT != "noproof":
                html = ('<div class="qcld_woofloating_action_button"><input id="qc_fab_keyword" value="'
                        f'{form.get("qc_fab_keyword", "")}"></div><div class="wpb-search-result"><p>No Result Found! </p></div>')
                return self._json(200, {"html": html})
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
