#!/usr/bin/env python3
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases, posted values written back raw; patched: later releases, values escaped;
# inactive: affected readmes, AJAX action unknown and no payment page; subdir: vuln under /blog;
# other: other products' readmes; echo: every request written back as received.
MODE = os.environ.get("LOT6275_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"
README = {
    "disqus-popular-posts": ("=== Disqus Popular Posts ===\nContributors: godthor\nStable tag: %s\n", "2.1.1", "2.1.2"),
    "mass-custom-fields-manager": ("=== Mass Custom Fields Manager ===\nContributors: Oren Yomtov\nStable tag: %s\n",
                                   "1.5", "1.6"),
    "emailshroud": ("=== Plugin Name ===\nContributors: juliano\nStable tag: trunk\n\nEmailShroud\n\n"
                    "== Changelog ==\n\n= %s = \n* x\n", "2.2.1", "2.2.2"),
    "snippy": ("=== Snippy ===\nContributors: pqina\nStable tag: %s\n", "1.4.1", "1.4.2"),
    "wp-service-payment-form-with-authorizenet": (
        "=== WP Service Payment Form With Authorize.net ===\nContributors: shivtiwari\nStable tag: %s\n",
        "2.6.3", "2.6.4"),
}


def payment_form(card):
    value = ""
    if card is not None:
        # WordPress slashes the posted quotes; the fixed build escapes the value
        value = ' value="%s"' % (html.escape(card) if FIXED else card.replace('"', '\\"'))
    return ('<form method="post" id="wpspf_form"><table><tr><td><input id="authorizenet_lightweight-card-number"'
            '%s class="form-field" name="wpspf_authorizenet_card-number" type="text"></td></tr></table></form>' % value)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        if MODE == "subdir":
            if not url.path.startswith("/blog/"):
                return None, {}
            return url.path[len("/blog"):], parse_qs(url.query)
        return url.path, parse_qs(url.query)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, self.path)
        path, query = self._route()
        if path is None:
            return self._send(404, "Not found")
        parts = path[len(PLUGINS):].split("/") if path.startswith(PLUGINS) else []
        if len(parts) == 2 and parts[1] == "readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nContributors: someone\nStable tag: 1.0\n", "text/plain")
            if parts[0] in README:
                text, affected, later = README[parts[0]]
                return self._send(200, text % (later if FIXED else affected), "text/plain; charset=UTF-8")
        if path == "/" and query.get("rest_route") == ["/wp/v2/pages"] and MODE in ("vuln", "patched", "subdir"):
            prefix = "/blog" if MODE == "subdir" else ""
            link = "http://mock.invalid%s/pay/" % prefix
            return self._send(200, json.dumps([{"link": link, "content": {"rendered": payment_form(None)}}]),
                              "application/json")
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "echo":
            return self._send(200, body)
        path, _ = self._route()
        form = parse_qs(body)
        if path == "/wp-admin/admin-ajax.php":
            if MODE not in ("vuln", "patched", "subdir") or form.get("action") != ["dpp_render"]:
                return self._send(400, "0")
            title = parse_qs(form.get("shortcode_atts", [""])[0]).get("title", [""])[0]
            return self._send(200, '<h4 class="dpp_title">%s</h4>' % (html.escape(title) if FIXED else title))
        if path == "/pay/" and MODE in ("vuln", "patched", "subdir"):
            card = form.get("wpspf_authorizenet_card-number", [None])[0]
            return self._send(200, "<html><body>%s</body></html>" % payment_form(card))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
