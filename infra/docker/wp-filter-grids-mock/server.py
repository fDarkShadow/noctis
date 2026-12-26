#!/usr/bin/env python3
"""Filter & Grids mock (CVE-2024-6164).

vuln: 2.8.31 assets, any layout path is included. patched: 2.8.34, layouts are whitelisted.
noasset: vulnerable inclusion, assets without ?ver=. filtered: 2.8.31 assets, admin-ajax answers 403.
catchall: every admin-ajax reply carries OPML. other: a site without the plugin."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FG_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)

    def _route(self):
        parts = urlsplit(self.path)
        if not parts.path.startswith(PREFIX):
            return None, {}
        return parts.path[len(PREFIX):] or "/", parse_qs(parts.query, keep_blank_values=True)

    def do_GET(self):
        path, _ = self._route()
        if path != "/":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "<html><body><script src=\"/wp-content/plugins/other/js/script.min.js?ver=1.0.0\"></script></body></html>")
        ver = "" if MODE == "noasset" else "?ver=" + ("2.8.34" if MODE in ("patched", "catchall") else "2.8.31")
        base = PREFIX + "/wp-content/plugins/ymc-smart-filter/includes/assets/js/"
        return self._send(200, "<html><head><script id=\"smart-filter-js-extra\">\nvar _smart_filter_object = "
                          "{\"ajax_url\":\"/wp-admin/admin-ajax.php\",\"nonce\":\"44da5921b5\",\"current_page\":\"1\"};\n"
                          "</script>\n<script src=\"" + base + "script.min.js" + ver + "\"></script></head><body></body></html>")

    def do_POST(self):
        path, _ = self._route()
        form = self._form()
        if MODE == "other" or path != "/wp-admin/admin-ajax.php" or form.get("action") != ["ymc_get_posts"]:
            return self._send(400, "0")
        if form.get("nonce_code") != ["44da5921b5"]:
            return self._send(403, "")
        if MODE == "filtered":
            return self._send(403, "Forbidden")
        layout = re.search(r'"post_layout":"([^"]*)"', form.get("params", [""])[0])
        layout = layout.group(1) if layout else ""
        opml = '<?xml version=\\"1.0\\"?>\\n<opml version=\\"1.0\\">\\n<\\/opml>'
        included = MODE in ("vuln", "noasset") and layout == "../" * 8 + "wp-links-opml"
        if MODE == "catchall" or included:
            data = opml
        else:
            data = "<div class='ymc-error'>Post Layout is not available.<\\/div>"
        return self._send(200, '{"data":"' + data + '","found":1}', "application/json; charset=UTF-8")



if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
