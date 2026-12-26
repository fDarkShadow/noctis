#!/usr/bin/env python3
"""WordPress mock for User Extra Fields, Category Ajax Filter, Really Simple Security, OneAll Social
Login and Sign In With Google. PRODUCT picks one; MODE vuln|patched. VARIANT:
'' normal; 'other' nothing of the product; 'asset' only the version printed on a page; 'libs' only
bundled libraries; 'foreign' another plugin's readme under the same slug; 'blocked' AJAX action refused
(readme only); 'nofa' two-factor routes absent; 'echo' a catch-all repeating the request body;
'opml_everywhere' a catch-all answering the same OPML-wrapping reply to every layout."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
VARIANT = os.environ.get("VARIANT", "")

# product: (slug, readme file, title and contributors, affected version, later version)
PLUGINS = {
    "extra": ("wp-user-extra-fields", "readme.txt", "User Extra Fields", "vanquish", "16.5", "16.6"),
    "caf": ("category-ajax-filter", "readme.txt", "Category Ajax Filter", "TrustyPlugins", "2.8.2", "2.8.3"),
    "rsssl": ("really-simple-ssl", "readme.txt", "Really Simple Security", "RogierLankhorst", "9.1.1.1", "9.1.2"),
    "oneall": ("oa-social-login", "readme.txt", "Social Login", "OneAll.com", "5.9.0", "5.10.0"),
    "siwg": ("sign-in-with-google", "README.txt", "Sign In With Google", "tarecord", "1.8.0", "1.8.2"),
}

OPML = ('<div class="status"></div><?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n'
        '\t\t<!-- generator="WordPress/6.7" -->\n\t</head>\n\t<body>\n</body>\n</opml>\n')


def php_json(obj):
    return json.dumps(obj, separators=(",", ":")).replace("/", "\\/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _plugin(self):
        return None if VARIANT == "other" else PLUGINS.get(PRODUCT)

    def do_GET(self):
        path = self.path.split("?")[0]
        core = '<script src="/wp-includes/js/jquery.js?ver=6.8.1"></script>'
        comment = ""
        plugin = self._plugin()
        if plugin:
            slug, readme, title, who, old, new = plugin
            ver = old if VULN else new
            base = f"/wp-content/plugins/{slug}/"
            if VARIANT not in ("asset", "libs") and path == base + readme:
                if VARIANT == "foreign":
                    title, who = "Social Login", "someoneelse"
                return self._send(200, f"=== {title} ===\nContributors: {who}\nStable tag: {ver}\n")
            if VARIANT == "asset":
                if PRODUCT == "extra":
                    core += f'<script src="{base}assets/js/frontend.js?ver={ver}"></script>'
                if PRODUCT == "oneall":
                    comment = f"<!-- OneAll.com / Social Login for WordPress / v{ver} -->"
                if PRODUCT == "siwg":
                    # the fixed releases still label their assets 1.8.0
                    asset = "1.7.0" if VULN else "1.8.0"
                    core += f'<link href="{base}src/public/css/sign-in-with-google-public.css?ver={asset}">'
            if VARIANT == "libs":
                core += f'<script src="{base}assets/js/select2.min.js?ver=1.2.1"></script>'
                core += f'<script src="{base}vendor/swiper/main.js?ver=1.4.5"></script>'
        if path in ("/", "/wp-login.php"):
            return self._send(200, f"<html><head>{comment}{core}</head><body>WordPress</body></html>", "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        path, _, query = self.path.partition("?")
        if VARIANT == "echo":
            return self._send(200, raw, "application/json")
        if not self._plugin():
            return self._send(404, "Not found")
        if PRODUCT == "caf" and path == "/wp-admin/admin-ajax.php":
            if VARIANT == "blocked":
                return self._send(403, "0")
            layout = parse_qs(raw).get("params[caf-post-layout]", [""])[0]
            found = VULN and layout == "../../../../../../wp-links-opml"
            if found or VARIANT == "opml_everywhere":
                return self._send(200, php_json({"status": 500, "content": OPML, "found": 0}), "text/xml")
            missing = ('<div class="status"></div><div class=\'error-of-post-layout error-caf\'>'
                       'Post Layout is not Available.</div>')
            return self._send(200, php_json({"status": 404, "content": missing}), "text/html")
        route = "rest_route=/reallysimplessl/v1/two_fa/skip_onboarding"
        if PRODUCT == "rsssl" and path == "/" and query == route:
            if VARIANT == "nofa":
                return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
            try:
                data = json.loads(raw)
            except ValueError:
                data = {}
            if VULN and data.get("user_id") == 0:
                return self._send(200, php_json({"redirect_to": data.get("redirect_to")}), "application/json")
            return self._send(500, '{"code":"wp_die","message":"","data":{"status":500},"additional_errors":[]}',
                              "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
