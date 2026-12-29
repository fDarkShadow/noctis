#!/usr/bin/env python3
"""Mock for two reflected XSS tests (CVE-2025-23585, CVE-2025-23587).

LOT_PRODUCT googl   Goo.gl Url Shorter: admin-ajax.php?action=GUS_api echoes `callback` on an invalid long_url
LOT_PRODUCT aiob    all-in-one-box-login: a page holding [aiob-login] echoes `error_msg` before the form
LOT_MODE    vuln | patched (the parameter comes back HTML-escaped)
LOT_VARIANT other   another plugin answers: same reflection, none of the product's markers
            nopage  (aiob) the plugin is installed but no page carries the form
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "googl")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT_VARIANT", "")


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

    def _value(self, raw):
        return raw if VULN else html.escape(raw)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if PRODUCT == "googl":
            self._googl(url.path, q)
        else:
            self._aiob(url.path, q)

    def _googl(self, path, q):
        if path == "/wp-admin/admin-ajax.php" and q.get("action") == "GUS_api":
            error = "Unknown request." if VARIANT == "other" else "Please input a valid long url."
            body = '{"error":"%s"}' % error
            if q.get("callback"):
                body = "%s(%s)" % (self._value(q["callback"]), body)
            self._send(200, body)
        elif path == "/wp-admin/admin-ajax.php":
            self._send(400, "0")
        else:
            self._send(404, "Not found")

    def _aiob(self, path, q):
        slug = "other-login" if VARIANT == "other" else "all-in-one-login"
        name = "other-login" if VARIANT == "other" else "aiob-login"
        assets = '<script src="/wp-content/plugins/%s/js/script.js?ver=1.7"></script>' % slug
        if path == "/wp-content/plugins/all-in-one-login/readme.txt" and VARIANT != "other":
            self._send(200, "=== Plugin Name ===\nStable tag: 4.3\n\nuser shortcode [aiob-login]\n", "text/plain")
        elif path == "/":
            self._send(200, '<html><body><a href="/member-area/">Member area</a>%s</body></html>' % assets)
        elif path == "/member-area/" and VARIANT != "nopage":
            msg = self._value(q.get("error_msg", ""))
            action = "other_login_ac" if VARIANT == "other" else "aiob_login_ac"
            self._send(200, '<html><body>    %s    <form action="/wp-admin/admin-post.php" method="post">\n'
                            '<input type="hidden" name="action" value="%s">\n</form>%s<!-- %s --></body></html>'
                            % (msg, action, assets, name))
        elif path == "/member-area/":
            self._send(200, "<html><body>Members only.</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
