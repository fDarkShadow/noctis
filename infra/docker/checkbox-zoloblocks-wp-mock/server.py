#!/usr/bin/env python3
"""WordPress stand-in for lot 6449. MOCK_PRODUCT picks the plugin, MOCK_MODE vuln|patched its release."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "none")
# hide: the active probe is blocked, only the readme remains
HIDE = os.environ.get("MOCK_HIDE", "") == "1"
# inactive: the files are served but WordPress loads none of the plugin's code
INACTIVE = os.environ.get("MOCK_INACTIVE", "") == "1"
NONCE = "0a1b2c3d4e"

README = {
    "zoloblocks": ("readme.txt", "ZoloBlocks - Gutenberg Block Editor Plugin", "2.3.11", "2.3.12"),
    "simple-user-capabilities": ("readme.txt", "Simple User Capabilities", "1.0", "1.1"),
    "checkbox": ("README.txt", "Checkbox", "2.8.10", "2.8.11"),
    "download-manager": ("readme.txt", "Download Manager", "3.3.30", "3.3.31"),
    "the-events-calendar": ("readme.txt", "The Events Calendar", "6.15.9", "6.15.10"),
}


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT in README:
            name, title, old, new = README[PRODUCT]
            if url.path == f"/wp-content/plugins/{PRODUCT}/{name}":
                version = old if VULN else new
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "the-events-calendar" and "rest_route=/tribe_events/v2/" in url.query:
            body = self._body()
            if HIDE:
                return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
            if VULN and body and json.loads(body).get("key") is True:
                report = '<dl class="support-stats"><dt>Home URL</dt><dd class="support-stats-string">x</dd></dl>'
                return self._send(200, json.dumps(report).replace("/", "\\/"), "application/json")
            return self._send(200, '{"success":false,"data":"Invalid Key"}', "application/json")
        if url.path == "/":
            page = "<html><body>home</body></html>"
            if PRODUCT == "zoloblocks" and not HIDE and not INACTIVE:
                page = (
                    '<html><script id="zolo-block-localize-js-extra">\n'
                    'var zoloSettings = {"ajaxurl":"http:\\/\\/wp\\/wp-admin\\/admin-ajax.php",'
                    f'"zolo_pro_status":"inactive","zolo_nonce":"{NONCE}"}};\n</script></html>'
                )
            return self._send(200, page)
        return self._send(404, "Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        form = {k: v[0] for k, v in parse_qs(self._body()).items()}
        action = form.get("action")
        if HIDE:
            return self._send(403, "Forbidden")
        if INACTIVE:
            return self._send(400, "0")
        if PRODUCT == "zoloblocks" and VULN and action == "zolo_update_popup_status":
            if form.get("nonce") != NONCE:
                return self._send(403, "-1")
            if "post_id" not in form:
                return self._send(200, '{"status":"error","message":"Post ID is missing!"}', "application/json")
        if PRODUCT == "simple-user-capabilities" and VULN and action == "reset_capability":
            if "user_id" not in form:
                return self._send(500, "<p>There has been a critical error on this website.</p>")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
