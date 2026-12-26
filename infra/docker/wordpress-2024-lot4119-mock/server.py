#!/usr/bin/env python3
# Mock for the Strapi (CVE-2024-34065), Canto (CVE-2024-25096), Bricks (CVE-2024-25600), Coupon Referral Program
# (CVE-2024-25100) and MoveTo (CVE-2024-25913) tests. LOT_PRODUCT picks the product, LOT_MODE the build,
# LOT_VARIANT an edge case.
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "canto")
VARIANT = os.environ.get("LOT_VARIANT", "")

PLUGINS = {
    "coupon": ("coupon-referral-program", "Coupon Referral Program", "1.8.3", "1.8.4",
               "public/js/coupon-referral-program-public.js"),
    "moveto": ("moveto", "MoveTo", "6.2", "6.3", "assets/js/moveto-front.js"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, content_type="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        getattr(self, "get_" + ("plugin" if PRODUCT in PLUGINS else PRODUCT))(url.path, parse_qs(url.query))

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        url = urlsplit(self.path)
        route = url.path if url.path != "/" else parse_qs(url.query).get("rest_route", [""])[0]
        if PRODUCT != "bricks" or not route.endswith("/bricks/v1/render_element"):
            return self.reply(404, "Not found")
        if VARIANT == "echo":
            return self.reply(200, body, "application/json")
        if not VULN:
            return self.reply(401, '{"code":"rest_forbidden"}', "application/json")
        match = re.search(r"'noctis' \. \((\d+)\*(\d+)\)", body)
        if '"nonce":"a1b2c3d4e5"' not in body or not match:
            return self.reply(403, '{"code":"rest_cookie_invalid_nonce"}', "application/json")
        product = int(match.group(1)) * int(match.group(2))
        self.reply(200, json.dumps({"data": {"html": f"Exception: noctis{product}"}}), "application/json")

    def get_strapi(self, path, query):
        powered = [] if VARIANT == "other" else [("X-Powered-By", "Strapi <strapi.io>")]
        match = re.fullmatch(r"/api/connect/([a-z0-9]+)", path)
        if not match:
            return self.reply(404, "Not found", headers=powered)
        github = "https://github.com/login/oauth/authorize?client_id=k&response_type=code"
        if VARIANT == "other":
            return self.reply(302, "", headers=[("Location", github)])
        if match.group(1) != "google" or VARIANT == "disabled":
            return self.reply(400, '{"error":{"message":"This provider is disabled"}}', "application/json", powered)
        if not VULN and query.get("callback"):
            return self.reply(400, '{"error":{"message":"Invalid callback URL provided"}}', "application/json", powered)
        self.reply(302, "", headers=powered + [("Location", github)])

    def get_canto(self, path, query):
        version = ("3.0.7" if VARIANT == "v307" else "3.0.6") if VULN else "3.0.9"
        if path == "/wp-content/plugins/canto/readme.txt":
            return self.reply(200, f"=== Canto ===\nStable tag: {version}\n", "text/plain")
        if path != "/wp-content/plugins/canto/includes/lib/download.php":
            return self.reply(404, "Not found")
        abspath = query.get("wp_abspath", [""])[0]
        if version == "3.0.7":
            return self.reply(500, "")
        # 3.0.9 ignores wp_abspath and always redirects to the login page
        if version == "3.0.6" and abspath != "../../../../..":
            if VARIANT == "errors":
                return self.reply(200, "<br />\n<b>Warning</b>:  require_once(" + abspath +
                                  "/wp-admin/admin.php): Failed to open stream\n")
            return self.reply(500, "")
        host = self.headers.get("Host", "localhost")
        back = f"http%3A%2F%2F{host}%2Fwp-content%2Fplugins%2Fcanto%2Fincludes%2Flib%2Fdownload.php"
        self.reply(302, "", headers=[("Location", f"http://{host}/wp-login.php?redirect_to={back}&reauth=1")])

    def get_bricks(self, path, query):
        version = "1.9.6" if VULN else "1.9.6.1"
        if path == "/wp-content/themes/bricks/style.css":
            return self.reply(200, f"/*\nTheme Name: Bricks\nVersion: {version}\n*/\n", "text/css")
        if path == "/":
            if VARIANT == "nononce":
                return self.reply(200, "<html><body>Home</body></html>")
            return self.reply(200, '<html><body><script>var bricksData = {"ajaxUrl":"/wp-admin/admin-ajax.php",'
                                   '"nonce":"a1b2c3d4e5","postId":"1"};</script></body></html>')
        self.reply(404, "Not found")

    def get_plugin(self, path, query):
        slug, name, vulnerable, fixed, asset = PLUGINS[PRODUCT]
        version = vulnerable if VULN else fixed
        if VARIANT == "other":
            return self.reply(200, "<html><body>Another site</body></html>") if path == "/" else self.reply(404, "")
        if path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT == "":
            return self.reply(200, f"=== {name} ===\nStable tag: {version}\n", "text/plain")
        if path == "/":
            base = f"/wp-content/plugins/{slug}/"
            if VARIANT == "asset":
                tags = f'<script src="{base}{asset}?ver={version}"></script>'
            elif VARIANT == "libs":
                tags = f'<script src="{base}assets/swiper/swiper.min.js?ver=1.2.0"></script>'
            elif VARIANT == "wpver":
                tags = ('<meta name="generator" content="WordPress 6.2" />'
                        f'<script src="{base}{asset}?ver=6.2"></script>')
            else:
                tags = ""
            return self.reply(200, f"<html><head>{tags}</head><body>Home</body></html>")
        self.reply(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
